//! `proxy` subcommand: a loopback TCP listener relayed through one session, held by the
//! daemon by default or by this process with `--foreground`.

use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use clap::Args;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use vpn_cli::control::{self, Answerer, ControlError, PromptOutcome, PromptQuestion};
use vpn_cli::daemon::protocol::{PromptKind, Request, Response, SecretText};
use vpn_cli::daemon::{connect_session, remote_label, transport};
use vpn_client::{
    ConnectOptions, PromptAnswer, PromptId, PromptRequest, Prompter, Session, VpnClient,
};

use crate::session_cmds::{
    TerminalAnswerer, control_failure, exchange_prompting, profile_ref, runtime_dir, spawn,
};
use crate::{EXIT_RUNTIME, EXIT_USAGE, failure, profiles_dir};

/// Arguments of `vpn-client proxy`.
#[derive(Args)]
pub(crate) struct ProxyArgs {
    /// Profile name
    #[arg(long, value_name = "NAME", value_parser = crate::profile_name)]
    profile: String,
    /// Local loopback address to listen on
    #[arg(long, value_name = "SOCKETADDR")]
    listen: SocketAddr,
    /// Address inside the tunnel to relay connections to
    #[arg(long, value_name = "SOCKETADDR")]
    remote: SocketAddr,
    /// Maximum number of concurrent relayed connections
    #[arg(long, value_name = "N", default_value = "64")]
    max_connections: NonZeroU16,
    /// Hold the session in this process instead of the daemon
    #[arg(long)]
    foreground: bool,
}

/// Runs the proxy until Ctrl-C.
pub(crate) async fn run(dir: Option<PathBuf>, verbose: u8, args: ProxyArgs) -> ExitCode {
    if let Err(e) = vpn_client::proxy::ensure_loopback(args.listen) {
        eprintln!("error: {e}");
        return ExitCode::from(EXIT_USAGE);
    }
    if args.foreground {
        foreground(dir, args).await
    } else {
        attached(dir, verbose, args).await
    }
}

/// Attaches a listener in the daemon (starting it if needed) and keeps it until Ctrl-C.
/// The daemon disconnects the profile afterwards unless `connect` connected it.
async fn attached(dir: Option<PathBuf>, verbose: u8, args: ProxyArgs) -> ExitCode {
    let (run, target, spawn) = match (
        runtime_dir(),
        profile_ref(dir, &args.profile),
        spawn(verbose),
    ) {
        (Ok(run), Ok(target), Ok(spawn)) => (run, target, spawn),
        (Err(code), ..) | (_, Err(code), _) | (.., Err(code)) => return code,
    };
    // `ctrl_c` registers its handler on first poll: poll it once now, before the listener
    // is announced, so a Ctrl-C after the announcement is never lost.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    tokio::select! {
        biased;
        _ = &mut ctrl_c => return ExitCode::SUCCESS,
        () = std::future::ready(()) => {}
    }
    let mut stream = match control::open_or_spawn(&run, &spawn).await {
        Ok(stream) => stream,
        Err(ControlError::Identity(message)) => {
            eprintln!("error: {message}; `proxy --foreground` runs without the daemon");
            return ExitCode::from(EXIT_RUNTIME);
        }
        Err(e) => return control_failure(&e),
    };
    let request = Request::ProxyAttach {
        target,
        listen: args.listen,
        remote: args.remote,
        max_connections: args.max_connections,
    };
    match exchange_prompting(&mut stream, &request, &args.profile).await {
        Ok(Response::ProxyListening { listen, session }) => {
            eprintln!("connected {}", session.session_id);
            eprintln!("listening on {listen}");
        }
        Ok(other) => {
            eprintln!("error: unexpected reply from the daemon: {other:?}");
            return ExitCode::from(EXIT_RUNTIME);
        }
        Err(code) => return code,
    }
    let mut byte = [0u8; 1];
    tokio::select! {
        _ = &mut ctrl_c => ExitCode::SUCCESS,
        _ = stream.read(&mut byte) => {
            eprintln!("error: the daemon closed the proxy");
            ExitCode::from(EXIT_RUNTIME)
        }
    }
}

/// Holds the session in this process, as before the daemon existed. The profile-name
/// lock keeps the daemon or another foreground proxy from running the same profile.
async fn foreground(dir: Option<PathBuf>, args: ProxyArgs) -> ExitCode {
    let dir = match profiles_dir(dir) {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    let run = match runtime_dir() {
        Ok(run) => run,
        Err(code) => return code,
    };
    let _profile_lock = match profile_lock(&run, &args.profile) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let config = match vpn_cli::daemon::load_connect_config(&dir, &args.profile) {
        Ok(config) => config,
        Err(e) => return failure(&e),
    };
    let prompter = Arc::new(TerminalPrompter {
        profile: args.profile.clone(),
        remote: remote_label(&config),
        refused: Mutex::new(None),
    });
    let mut options = ConnectOptions::default();
    if config.needs_prompter() {
        options.session.prompter = Some(Arc::clone(&prompter) as Arc<dyn Prompter>);
    }
    let client = VpnClient::new();
    let session = match connect_session(&client, config, options).await {
        Ok(session) => session,
        Err(e) => {
            // A prompt this process could not show explains the failure better.
            let refused = prompter
                .refused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            return match refused {
                Some(reason) => {
                    eprintln!("error: {reason}");
                    ExitCode::from(EXIT_RUNTIME)
                }
                None => failure(&e),
            };
        }
    };
    eprintln!("connected {}", session.id());

    let listener = match TcpListener::bind(args.listen).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("error: bind {}: {e}", args.listen);
            disconnect(session).await;
            return ExitCode::from(EXIT_RUNTIME);
        }
    };
    // Install the SIGINT handler before announcing readiness: `ctrl_c` registers it on
    // first poll.
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    tokio::select! {
        biased;
        _ = &mut ctrl_c => {
            drop(listener);
            return if disconnect(session).await {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_RUNTIME)
            };
        }
        () = std::future::ready(()) => {}
    }
    match listener.local_addr() {
        Ok(addr) => eprintln!("listening on {addr}"),
        Err(e) => {
            eprintln!("error: {e}");
            disconnect(session).await;
            return ExitCode::from(EXIT_RUNTIME);
        }
    }

    let session = Arc::new(session);
    vpn_cli::relay::serve(
        &listener,
        &session,
        args.remote,
        args.max_connections,
        async {
            let _ = ctrl_c.await;
        },
    )
    .await;
    drop(listener);
    let Ok(session) = Arc::try_unwrap(session) else {
        unreachable!("every relay task has stopped");
    };
    if disconnect(session).await {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_RUNTIME)
    }
}

/// Takes the profile-name lock shared with the daemon; refuses when the daemon or
/// another `proxy --foreground` holds the name, from any profiles directory.
fn profile_lock(run: &std::path::Path, name: &str) -> Result<std::fs::File, ExitCode> {
    let fail = |message: String| {
        eprintln!("error: {message}");
        ExitCode::from(EXIT_RUNTIME)
    };
    if let Err(e) = transport::prepare_runtime_dir(run) {
        return Err(fail(e));
    }
    let path = transport::profile_lock_path(run, name);
    match transport::try_lock(&path) {
        Ok(Some(lock)) => Ok(lock),
        Ok(None) => Err(fail(format!(
            "profile {name} is already in use by the daemon or another `proxy --foreground`"
        ))),
        Err(e) => Err(fail(format!("{}: {e}", path.display()))),
    }
}

/// Answers a foreground session's prompts on this process's terminal, with the same
/// prefix as relayed prompts. Each prompt is asked anew, a reconnect's too.
struct TerminalPrompter {
    profile: String,
    remote: String,
    /// Why a prompt could not be shown, for the error message.
    refused: Mutex<Option<String>>,
}

impl TerminalPrompter {
    async fn ask(&self, request: PromptRequest) -> PromptAnswer {
        let (kind, label) = match request {
            PromptRequest::Secret { label } => (PromptKind::Secret, label),
            PromptRequest::Otp { message } => (PromptKind::Otp, message),
            _ => return PromptAnswer::Dismissed,
        };
        let question = PromptQuestion {
            kind,
            text: control::prompt_text(&self.profile, &self.remote, &label),
        };
        let asked = tokio::task::spawn_blocking(move || TerminalAnswerer.answer(&question)).await;
        let refused = match asked {
            Ok(PromptOutcome::Answer(text)) => {
                return PromptAnswer::Text(SecretText::new(text).to_secret());
            }
            Ok(PromptOutcome::Dismiss) => return PromptAnswer::Dismissed,
            Ok(PromptOutcome::Refuse(reason)) => reason,
            Err(e) => format!("the prompt failed: {e}"),
        };
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(refused);
        PromptAnswer::Dismissed
    }
}

impl Prompter for TerminalPrompter {
    fn prompt<'life0, 'async_trait>(
        &'life0 self,
        _id: PromptId,
        request: PromptRequest,
    ) -> Pin<Box<dyn Future<Output = PromptAnswer> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(self.ask(request))
    }
}

/// Disconnects `session`; returns false after printing the error.
async fn disconnect(session: Session) -> bool {
    match session.disconnect().await {
        Ok(()) => true,
        Err(e) => {
            eprintln!("error: disconnect: {e}");
            false
        }
    }
}
