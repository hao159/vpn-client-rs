//! Command-line client for vpn-client-rs.
//!
//! Exit codes: 0 success, 1 runtime error, 2 usage or validation error. `connect`,
//! `status`, `disconnect` and `proxy` talk to a per-user daemon (ADR 0010).

mod profiles;
mod proxy;
mod session_cmds;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use vpn_client::{Error, Profile};

/// Exit code for usage and validation errors.
const EXIT_USAGE: u8 = 2;
/// Exit code for runtime errors.
const EXIT_RUNTIME: u8 = 1;

/// In-process VPN client: sessions never touch host interfaces, routes or DNS.
#[derive(Parser)]
#[command(name = "vpn-client", version)]
struct Cli {
    /// Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
    #[arg(long, global = true, value_name = "PATH")]
    profiles_dir: Option<PathBuf>,
    /// Log more on stderr (-v info, -vv debug)
    #[arg(short, long, global = true, action = ArgAction::Count)]
    verbose: u8,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List and import connection profiles
    Profiles {
        #[command(subcommand)]
        command: ProfilesCommand,
    },
    /// Connect a profile in the per-user daemon (started on demand)
    Connect(session_cmds::ConnectArgs),
    /// List the daemon's sessions
    Status(session_cmds::StatusArgs),
    /// Disconnect a profile, or every session
    Disconnect(session_cmds::DisconnectArgs),
    /// Relay local loopback TCP connections to one remote address through a session
    Proxy(proxy::ProxyArgs),
    /// Run the per-user control daemon (started on demand by other commands)
    #[command(hide = true)]
    Daemon,
}

#[derive(Subcommand)]
enum ProfilesCommand {
    /// Print one profile name per line
    List,
    /// Convert an OpenVPN .ovpn file into a profile and its key files
    #[cfg(feature = "openvpn")]
    Import(profiles::ImportArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // The daemon logs to its own file and builds its runtime after taking its lock.
    if matches!(cli.command, Command::Daemon) {
        return vpn_cli::daemon::main(cli.verbose);
    }
    init_logging(cli.verbose);
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => {
            let code = runtime.block_on(run(cli));
            // A prompt's read may still block on the terminal after the command is over;
            // exiting must not wait for it.
            runtime.shutdown_background();
            code
        }
        Err(e) => {
            eprintln!("error: tokio runtime: {e}");
            ExitCode::from(EXIT_RUNTIME)
        }
    }
}

async fn run(cli: Cli) -> ExitCode {
    match cli.command {
        Command::Profiles {
            command: ProfilesCommand::List,
        } => match profiles_dir(cli.profiles_dir) {
            Ok(dir) => profiles::list(&dir),
            Err(code) => code,
        },
        #[cfg(feature = "openvpn")]
        Command::Profiles {
            command: ProfilesCommand::Import(args),
        } => match profiles_dir(cli.profiles_dir) {
            Ok(dir) => profiles::import(&dir, &args),
            Err(code) => code,
        },
        Command::Connect(args) => session_cmds::connect(cli.profiles_dir, cli.verbose, args).await,
        Command::Status(args) => session_cmds::status(args).await,
        Command::Disconnect(args) => session_cmds::disconnect(cli.profiles_dir, args).await,
        Command::Proxy(args) => proxy::run(cli.profiles_dir, cli.verbose, args).await,
        Command::Daemon => unreachable!("handled before the runtime starts"),
    }
}

fn init_logging(verbose: u8) {
    let level = match verbose {
        0 => LevelFilter::WARN,
        1 => LevelFilter::INFO,
        _ => LevelFilter::DEBUG,
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(level.into())
                .from_env_lossy(),
        )
        .with_writer(std::io::stderr)
        .init();
}

/// `--profiles-dir`, else the platform default; prints the error and returns exit 2 when neither exists.
/// clap parser for `--profile`: refuses a name the profile loader would refuse, so a
/// bad name is a usage error before any daemon contact.
fn profile_name(name: &str) -> Result<String, String> {
    vpn_client::platform::check_profile_name(name)?;
    Ok(name.to_owned())
}

fn profiles_dir(dir: Option<PathBuf>) -> Result<PathBuf, ExitCode> {
    dir.or_else(Profile::default_dir).ok_or_else(|| {
        eprintln!(
            "error: no default profiles directory (HOME, XDG_CONFIG_HOME or APPDATA unset); pass --profiles-dir"
        );
        ExitCode::from(EXIT_USAGE)
    })
}

/// Prints `e` and maps it to an exit code: profile errors are validation errors.
fn failure(e: &Error) -> ExitCode {
    eprintln!("error: {e}");
    match e {
        Error::Profile(_) => ExitCode::from(EXIT_USAGE),
        _ => ExitCode::from(EXIT_RUNTIME),
    }
}
