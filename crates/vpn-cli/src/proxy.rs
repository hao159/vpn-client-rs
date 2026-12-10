//! `proxy` subcommand: a loopback TCP listener relayed through one session.

use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use tokio::net::TcpListener;
use vpn_client::{ConnectOptions, Profile, Session, VpnClient};

use crate::{EXIT_RUNTIME, EXIT_USAGE, failure, profiles_dir};

/// Arguments of `vpn-client proxy`.
#[derive(Args)]
pub(crate) struct ProxyArgs {
    /// Profile name
    #[arg(long, value_name = "NAME")]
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
}

/// Runs the proxy until Ctrl-C, then disconnects the session.
pub(crate) async fn run(dir: Option<PathBuf>, args: ProxyArgs) -> ExitCode {
    if let Err(e) = vpn_client::proxy::ensure_loopback(args.listen) {
        eprintln!("error: {e}");
        return ExitCode::from(EXIT_USAGE);
    }
    let dir = match profiles_dir(dir) {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    let config = match Profile::load(&dir, &args.profile).and_then(Profile::into_connect_config) {
        Ok(config) => config,
        Err(e) => return failure(&e),
    };
    let client = VpnClient::new();
    let session = match client.connect(config, ConnectOptions::default()).await {
        Ok(session) => session,
        Err(e) => return failure(&e),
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
