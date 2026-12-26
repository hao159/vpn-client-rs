//! `connect`, `status` and `disconnect`: clients of the per-user daemon (ADR 0010).

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgGroup, Args};
use serde::Serialize;
use vpn_cli::control::{
    self, Answerer, ClientStream, ControlError, PromptOutcome, PromptQuestion, RequestError, Spawn,
};
use vpn_cli::daemon::protocol::{
    ErrorClass, ProfileRef, PromptKind, Request, Response, SessionInfo, VERSION_1,
};
use vpn_cli::daemon::transport;
use vpn_client::{LegacyMechanism, SecurityWarning};
use zeroize::Zeroizing;

use crate::{EXIT_RUNTIME, EXIT_USAGE, profiles_dir};

/// Version of the `status --json` schema. Adding a field keeps it; removing or renaming
/// one bumps it (ADR 0010).
pub(crate) const STATUS_SCHEMA_VERSION: u32 = 1;

/// Arguments of `vpn-client connect`.
#[derive(Args)]
pub(crate) struct ConnectArgs {
    /// Profile name
    #[arg(long, value_name = "NAME", value_parser = crate::profile_name)]
    profile: String,
    /// Read password files outside the profiles directory (only for a profile you trust)
    #[arg(long)]
    allow_outside_secrets: bool,
}

/// Arguments of `vpn-client status`.
#[derive(Args)]
pub(crate) struct StatusArgs {
    /// Print JSON (`schema_version` 1) instead of text
    #[arg(long)]
    json: bool,
}

/// Arguments of `vpn-client disconnect`.
#[derive(Args)]
#[command(group(ArgGroup::new("target").required(true).args(["profile", "all"])))]
pub(crate) struct DisconnectArgs {
    /// Profile name
    #[arg(long, value_name = "NAME", value_parser = crate::profile_name)]
    profile: Option<String>,
    /// Disconnect every session
    #[arg(long)]
    all: bool,
    /// Also stop the daemon (with --all)
    #[arg(long, conflicts_with = "profile")]
    stop: bool,
}

/// The runtime directory, or the exit code after printing why there is none.
pub(crate) fn runtime_dir() -> Result<PathBuf, ExitCode> {
    transport::runtime_dir().map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(EXIT_RUNTIME)
    })
}

/// How this binary starts the daemon.
pub(crate) fn spawn(verbose: u8) -> Result<Spawn, ExitCode> {
    let exe = std::env::current_exe().map_err(|e| {
        eprintln!("error: cannot find the vpn-client binary: {e}");
        ExitCode::from(EXIT_RUNTIME)
    })?;
    Ok(Spawn {
        exe,
        verbose,
        env: Vec::new(),
    })
}

/// The profile named on the command line, with an absolute profiles directory (the
/// daemon runs in another working directory).
pub(crate) fn profile_ref(dir: Option<PathBuf>, name: &str) -> Result<ProfileRef, ExitCode> {
    let dir = profiles_dir(dir)?;
    let profiles_dir = std::path::absolute(&dir).map_err(|e| {
        eprintln!("error: {}: {e}", dir.display());
        ExitCode::from(EXIT_USAGE)
    })?;
    Ok(ProfileRef {
        profile: name.to_owned(),
        profiles_dir,
        allow_outside_secrets: false,
    })
}

/// Prints a control-channel failure and returns exit 1.
pub(crate) fn control_failure(e: &ControlError) -> ExitCode {
    eprintln!("error: {e}");
    ExitCode::from(EXIT_RUNTIME)
}

/// Prints a daemon error and maps its class to an exit code.
pub(crate) fn daemon_failure(class: ErrorClass, message: &str) -> ExitCode {
    eprintln!("error: {message}");
    match class {
        ErrorClass::Usage => ExitCode::from(EXIT_USAGE),
        ErrorClass::Runtime => ExitCode::from(EXIT_RUNTIME),
    }
}

/// Maps the result of a request to its response, or prints the failure and returns the
/// exit code.
fn outcome(result: Result<Response, RequestError>) -> Result<Response, ExitCode> {
    match result {
        Ok(Response::Error { class, message }) => Err(daemon_failure(class, &message)),
        Ok(response) => Ok(response),
        Err(e) => {
            eprintln!("error: {e}");
            Err(ExitCode::from(EXIT_RUNTIME))
        }
    }
}

/// Sends one request on `stream` and returns the response, or the exit code.
pub(crate) async fn exchange(
    stream: &mut ClientStream,
    request: &Request,
) -> Result<Response, ExitCode> {
    outcome(control::request(stream, request).await)
}

/// Sends a request for `profile` that may prompt, answering the prompts on the
/// terminal, and returns the final response or the exit code.
pub(crate) async fn exchange_prompting(
    stream: &mut ClientStream,
    request: &Request,
    profile: &str,
) -> Result<Response, ExitCode> {
    outcome(
        control::request_with_prompts(stream, request, profile, TerminalAnswerer::default()).await,
    )
}

/// Why a prompt cannot be answered without a terminal.
pub(crate) fn no_terminal(kind: PromptKind) -> String {
    match kind {
        PromptKind::Secret => {
            "profile needs a password; run in a terminal or add password_file".to_owned()
        }
        PromptKind::Otp => "profile needs a one-time code; run in a terminal".to_owned(),
    }
}

/// Answers prompts on the terminal without echo; refuses when stdin is not a terminal.
#[derive(Default)]
pub(crate) struct TerminalAnswerer {
    /// The terminal settings from before the prompt being read, if any.
    saved: std::sync::Mutex<Option<SavedTerminal>>,
}

impl TerminalAnswerer {
    fn saved(&self) -> std::sync::MutexGuard<'_, Option<SavedTerminal>> {
        self.saved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Answerer for TerminalAnswerer {
    fn answer(&self, question: &PromptQuestion) -> PromptOutcome {
        if !std::io::stdin().is_terminal() {
            return PromptOutcome::Refuse(no_terminal(question.kind));
        }
        *self.saved() = SavedTerminal::save();
        let read = rpassword::prompt_password(&question.text);
        self.saved().take();
        match read {
            Ok(text) => PromptOutcome::Answer(Zeroizing::new(text)),
            Err(e) => PromptOutcome::Refuse(format!("cannot read the answer: {e}")),
        }
    }

    fn cancelled(&self) {
        eprintln!();
        eprintln!("the prompt is no longer wanted; press Enter");
    }

    fn abandon(&self) {
        if let Some(saved) = self.saved().take() {
            saved.restore();
        }
        eprintln!();
    }
}

/// The terminal's settings, saved before a no-echo read so that an abandoned read does
/// not leave it without echo.
#[cfg(unix)]
struct SavedTerminal {
    tty: std::fs::File,
    termios: rustix::termios::Termios,
}

#[cfg(unix)]
impl SavedTerminal {
    /// The settings of `/dev/tty`, which is the terminal the prompt reads.
    fn save() -> Option<Self> {
        let tty = std::fs::File::open("/dev/tty").ok()?;
        let termios = rustix::termios::tcgetattr(&tty).ok()?;
        Some(SavedTerminal { tty, termios })
    }

    fn restore(self) {
        let _ = rustix::termios::tcsetattr(
            &self.tty,
            rustix::termios::OptionalActions::Now,
            &self.termios,
        );
    }
}

/// Not saved on Windows: putting the console mode back takes the console API through
/// raw FFI, which this crate does not use for prompts.
#[cfg(not(unix))]
struct SavedTerminal;

#[cfg(not(unix))]
impl SavedTerminal {
    fn save() -> Option<Self> {
        None
    }

    fn restore(self) {}
}

fn unexpected(response: &Response) -> ExitCode {
    eprintln!("error: unexpected reply from the daemon: {response:?}");
    ExitCode::from(EXIT_RUNTIME)
}

/// `connect --profile NAME`: starts the daemon if needed and connects the profile.
pub(crate) async fn connect(dir: Option<PathBuf>, verbose: u8, args: ConnectArgs) -> ExitCode {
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
    let mut stream = match control::open_or_spawn(&run, &spawn).await {
        Ok(stream) => stream,
        Err(e) => return control_failure(&e),
    };
    let profile = target.profile.clone();
    match exchange_prompting(&mut stream, &Request::Connect { target }, &profile).await {
        Ok(Response::Connected { session, .. }) => {
            println!("connected {} {}", session.profile, session.session_id);
            for line in legacy_warnings(&session.legacy_mechanisms) {
                eprintln!("{line}");
            }
            ExitCode::SUCCESS
        }
        Ok(other) => unexpected(&other),
        Err(code) => code,
    }
}

/// One line per legacy mechanism, with what it costs when this build knows it.
fn legacy_warnings(names: &[String]) -> Vec<String> {
    let line = |name: &String| match LegacyMechanism::from_name(name) {
        Some(mechanism) => format!("warning: {}", SecurityWarning::new(mechanism)),
        None => format!("warning: legacy mechanism {name} in use."),
    };
    names.iter().map(line).collect()
}

/// The `status --json` document.
#[derive(Serialize)]
struct StatusJson<'a> {
    schema_version: u32,
    sessions: &'a [SessionInfo],
}

/// `status [--json]`: lists the daemon's sessions; never starts the daemon.
pub(crate) async fn status(args: StatusArgs) -> ExitCode {
    let run = match runtime_dir() {
        Ok(run) => run,
        Err(code) => return code,
    };
    let sessions = match control::open(&run).await {
        Ok(mut stream) => match exchange(&mut stream, &Request::Status).await {
            Ok(Response::Sessions { sessions }) => sessions,
            Ok(other) => return unexpected(&other),
            Err(code) => return code,
        },
        Err(ControlError::NotRunning) => Vec::new(),
        Err(e) => return control_failure(&e),
    };
    let mut out = std::io::stdout().lock();
    let written = if args.json {
        let document = StatusJson {
            schema_version: STATUS_SCHEMA_VERSION,
            sessions: &sessions,
        };
        serde_json::to_writer(&mut out, &document)
            .map_err(std::io::Error::other)
            .and_then(|()| writeln!(out))
    } else if sessions.is_empty() {
        writeln!(out, "no sessions")
    } else {
        sessions.iter().try_for_each(|s| {
            write!(
                out,
                "{}\t{}\t{}\t{}\tup {}s\tdrops in {} out {}\t{}",
                s.profile,
                s.state,
                s.session_id,
                s.profiles_dir,
                s.uptime_s,
                s.netstack_drops.inbound,
                s.netstack_drops.outbound,
                s.protocol
            )?;
            if !s.legacy_mechanisms.is_empty() {
                write!(out, "\tlegacy: {}", s.legacy_mechanisms.join(","))?;
            }
            match &s.last_error {
                Some(error) => writeln!(out, "\terror: {error}"),
                None => writeln!(out),
            }
        })
    };
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(EXIT_RUNTIME)
        }
    }
}

/// `disconnect --profile NAME | --all [--stop]`: never starts the daemon.
pub(crate) async fn disconnect(dir: Option<PathBuf>, args: DisconnectArgs) -> ExitCode {
    let run = match runtime_dir() {
        Ok(run) => run,
        Err(code) => return code,
    };
    let target = match &args.profile {
        Some(name) => match profile_ref(dir, name) {
            Ok(target) => Some(target),
            Err(code) => return code,
        },
        None => None,
    };
    let mut stream = match control::open(&run).await {
        Ok(stream) => stream,
        Err(ControlError::NotRunning) => {
            return match &target {
                Some(target) => {
                    eprintln!("error: not connected: {}", target.profile);
                    ExitCode::from(EXIT_RUNTIME)
                }
                None => ExitCode::SUCCESS,
            };
        }
        Err(e) => return control_failure(&e),
    };
    match control::request(&mut stream, &Request::Disconnect { target }).await {
        // A daemon of the build before prompts were relayed: `--all --stop` still
        // stops it, and its sessions end with it.
        Err(RequestError::Version(VERSION_1)) if args.stop => {
            return match control::shutdown_version_1(&run).await {
                Ok(()) => {
                    println!("daemon stopping");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(EXIT_RUNTIME)
                }
            };
        }
        result => match outcome(result) {
            Ok(Response::Disconnected { profiles }) => {
                for profile in profiles {
                    println!("disconnected {profile}");
                }
            }
            Ok(other) => return unexpected(&other),
            Err(code) => return code,
        },
    }
    if args.stop {
        return stop_daemon(&run).await;
    }
    ExitCode::SUCCESS
}

/// Asks the daemon to exit.
async fn stop_daemon(run: &Path) -> ExitCode {
    let mut stream = match control::open(run).await {
        Ok(stream) => stream,
        Err(ControlError::NotRunning) => return ExitCode::SUCCESS,
        Err(e) => return control_failure(&e),
    };
    match exchange(&mut stream, &Request::Shutdown).await {
        Ok(Response::ShuttingDown) => {
            println!("daemon stopping");
            ExitCode::SUCCESS
        }
        Ok(other) => unexpected(&other),
        Err(code) => code,
    }
}
