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
use tokio::task::JoinHandle;
use vpn_cli::control::{self, Answerer, ControlError, PromptOutcome, PromptQuestion};
use vpn_cli::daemon::protocol::{PromptKind, Request, Response, SecretText};
use vpn_cli::daemon::{connect_session, remote_label, transport};
use vpn_client::{PromptAnswer, PromptId, PromptRequest, Prompter, Session, VpnClient};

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
    /// Read password files outside the profiles directory (only for a profile you trust)
    #[arg(long)]
    allow_outside_secrets: bool,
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
        (Ok(run), Ok(mut target), Ok(spawn)) => {
            target.allow_outside_secrets = args.allow_outside_secrets;
            (run, target, spawn)
        }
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
    let (config, mut options, reconnect) =
        match vpn_cli::daemon::load_connect_config(&dir, &args.profile, args.allow_outside_secrets)
        {
            Ok(loaded) => loaded,
            Err(e) => return failure(&e),
        };
    let prompter = Arc::new(TerminalPrompter::new(
        &args.profile,
        remote_label(&config),
        TerminalAnswerer::default(),
    ));
    let _restore = AbandonOnExit(Arc::clone(&prompter));
    if config.needs_prompter() {
        options.session.prompter = Some(Arc::clone(&prompter) as Arc<dyn Prompter>);
    }
    let client = VpnClient::new();
    let session = match connect_session(&client, config, options, reconnect).await {
        Ok(session) => session,
        Err(e) => {
            // A prompt this process could not show explains the failure better.
            let refused = lock(&prompter.refused).take();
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
///
/// One read runs on the terminal at a time. A prompt that is no longer wanted leaves its
/// read running, with a notice to press Enter, and the next prompt waits for that read
/// to end before it asks.
struct TerminalPrompter<A: Answerer> {
    profile: String,
    remote: String,
    /// Why a prompt could not be shown, for the error message.
    refused: Mutex<Option<String>>,
    answerer: Arc<A>,
    /// The terminal's read while it runs; kept here, so a prompt dropped mid-read leaves
    /// it to the next prompt to wait on. Holding the lock is asking on the terminal.
    reading: tokio::sync::Mutex<Option<JoinHandle<PromptOutcome>>>,
    /// The prompt the running read answers, until it is cancelled.
    current: Mutex<Option<PromptId>>,
}

impl<A: Answerer> TerminalPrompter<A> {
    fn new(profile: &str, remote: String, answerer: A) -> Self {
        TerminalPrompter {
            profile: profile.to_owned(),
            remote,
            refused: Mutex::new(None),
            answerer: Arc::new(answerer),
            reading: tokio::sync::Mutex::new(None),
            current: Mutex::new(None),
        }
    }

    async fn ask(&self, id: PromptId, request: PromptRequest) -> PromptAnswer {
        let (kind, label) = match request {
            PromptRequest::Secret { label } => (PromptKind::Secret, label),
            PromptRequest::Otp { message } => (PromptKind::Otp, message),
            _ => return PromptAnswer::Dismissed,
        };
        let question = PromptQuestion {
            kind,
            text: control::prompt_text(&self.profile, &self.remote, &label),
        };
        let mut reading = self.reading.lock().await;
        if let Some(stale) = reading.as_mut() {
            // A cancelled prompt's read: its answer is not used.
            let _ = stale.await;
        }
        let answerer = Arc::clone(&self.answerer);
        let read = reading.insert(tokio::task::spawn_blocking(move || {
            answerer.answer(&question)
        }));
        *lock(&self.current) = Some(id);
        let asked = read.await;
        *reading = None;
        lock(&self.current).take();
        let refused = match asked {
            Ok(PromptOutcome::Answer(text)) => {
                return PromptAnswer::Text(SecretText::new(text).to_secret());
            }
            Ok(PromptOutcome::Dismiss) => return PromptAnswer::Dismissed,
            Ok(PromptOutcome::Refuse(reason)) => reason,
            Err(e) => format!("the prompt failed: {e}"),
        };
        *lock(&self.refused) = Some(refused);
        PromptAnswer::Dismissed
    }

    /// Puts the terminal back if the command ends while a read still runs.
    fn abandon(&self) {
        if let Ok(reading) = self.reading.try_lock()
            && reading.as_ref().is_some_and(|read| !read.is_finished())
        {
            self.answerer.abandon();
        }
    }
}

impl<A: Answerer> Prompter for TerminalPrompter<A> {
    fn prompt<'life0, 'async_trait>(
        &'life0 self,
        id: PromptId,
        request: PromptRequest,
    ) -> Pin<Box<dyn Future<Output = PromptAnswer> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(self.ask(id, request))
    }

    fn cancel(&self, id: PromptId) {
        let mut current = lock(&self.current);
        if *current == Some(id) {
            *current = None;
            self.answerer.cancelled();
        }
    }
}

/// Abandons the terminal prompter's running read, if any, when the command returns.
struct AbandonOnExit<A: Answerer>(Arc<TerminalPrompter<A>>);

impl<A: Answerer> Drop for AbandonOnExit<A> {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use vpn_client::{ConnectConfig, MockBehavior, MockEngine, TunnelConfig};
    use zeroize::Zeroizing;

    use super::*;

    /// A user who leaves the first prompt open until told it is no longer wanted, then
    /// presses Enter, and types the password at the next one.
    struct SlowUser {
        asked: AtomicUsize,
        reading: AtomicUsize,
        most_reading: AtomicUsize,
        cancelled: AtomicUsize,
        enter: Mutex<mpsc::Sender<()>>,
        pressed: Mutex<mpsc::Receiver<()>>,
    }

    impl Answerer for SlowUser {
        fn answer(&self, _: &PromptQuestion) -> PromptOutcome {
            let reading = self.reading.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_reading.fetch_max(reading, Ordering::SeqCst);
            let outcome = if self.asked.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = lock(&self.pressed).recv_timeout(Duration::from_secs(10));
                PromptOutcome::Dismiss
            } else {
                PromptOutcome::Answer(Zeroizing::new("s3cret-password".to_owned()))
            };
            self.reading.fetch_sub(1, Ordering::SeqCst);
            outcome
        }

        fn cancelled(&self) {
            self.cancelled.fetch_add(1, Ordering::SeqCst);
            let _ = lock(&self.enter).send(());
        }
    }

    #[tokio::test]
    async fn a_timed_out_prompt_keeps_the_terminal_until_its_read_ends() {
        let (enter, pressed) = mpsc::channel();
        let prompter = Arc::new(TerminalPrompter::new(
            "corp",
            "mock".to_owned(),
            SlowUser {
                asked: AtomicUsize::new(0),
                reading: AtomicUsize::new(0),
                most_reading: AtomicUsize::new(0),
                cancelled: AtomicUsize::new(0),
                enter: Mutex::new(enter),
                pressed: Mutex::new(pressed),
            },
        ));
        let (engine, _peers) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: TunnelConfig {
                addresses: vec!["10.99.0.2/24".parse().unwrap()],
                dns: Vec::new(),
                mtu: 1420,
                routes: Vec::new(),
            },
            prompts: vec![PromptRequest::Secret {
                label: "Password".into(),
            }],
        });
        let mut options = vpn_client::ConnectOptions::default();
        options.session.prompter = Some(Arc::clone(&prompter) as Arc<dyn Prompter>);
        options.session.interactive_timeout = Duration::from_millis(200);
        let Ok(session) = VpnClient::new()
            .connect(ConnectConfig::Mock(engine), options)
            .await
        else {
            panic!("the retry's prompt is answered");
        };
        session.disconnect().await.unwrap();
        let user = &prompter.answerer;
        assert_eq!(user.asked.load(Ordering::SeqCst), 2);
        assert_eq!(user.cancelled.load(Ordering::SeqCst), 1);
        assert_eq!(
            user.most_reading.load(Ordering::SeqCst),
            1,
            "two reads ran on one terminal"
        );
    }
}
