//! `connect`, `status` and `disconnect`: clients of the per-user daemon (ADR 0010).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgGroup, Args};
use serde::Serialize;
use vpn_cli::control::{self, ClientStream, ControlError, Spawn};
use vpn_cli::daemon::protocol::{ErrorClass, ProfileRef, Request, Response, SessionInfo};
use vpn_cli::daemon::transport;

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

/// Sends one request on `stream` and returns the response, or the exit code.
pub(crate) async fn exchange(
    stream: &mut ClientStream,
    request: &Request,
) -> Result<Response, ExitCode> {
    match control::request(stream, request).await {
        Ok(Response::Error { class, message }) => Err(daemon_failure(class, &message)),
        Ok(response) => Ok(response),
        Err(e) => {
            eprintln!("error: {e}");
            Err(ExitCode::from(EXIT_RUNTIME))
        }
    }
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
        (Ok(run), Ok(target), Ok(spawn)) => (run, target, spawn),
        (Err(code), ..) | (_, Err(code), _) | (.., Err(code)) => return code,
    };
    let mut stream = match control::open_or_spawn(&run, &spawn).await {
        Ok(stream) => stream,
        Err(e) => return control_failure(&e),
    };
    match exchange(&mut stream, &Request::Connect { target }).await {
        Ok(Response::Connected { session, .. }) => {
            println!("connected {} {}", session.profile, session.session_id);
            ExitCode::SUCCESS
        }
        Ok(other) => unexpected(&other),
        Err(code) => code,
    }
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
            writeln!(
                out,
                "{}\t{}\t{}\t{}\tup {}s\tdrops in {} out {}",
                s.profile,
                s.state,
                s.session_id,
                s.profiles_dir,
                s.uptime_s,
                s.netstack_drops.inbound,
                s.netstack_drops.outbound
            )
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
    match exchange(&mut stream, &Request::Disconnect { target }).await {
        Ok(Response::Disconnected { profiles }) => {
            for profile in profiles {
                println!("disconnected {profile}");
            }
        }
        Ok(other) => return unexpected(&other),
        Err(code) => return code,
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
