//! Minimal loopback TCP proxy: every local connection is relayed to one remote
//! address through a WireGuard session. Stops on Ctrl-C.
//!
//! Usage: `cargo run --example tcp_proxy -- <profiles-dir> <profile> <listen-loopback-addr> <remote-addr>`

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::task::JoinSet;
use vpn_client::{ConnectOptions, Profile, Session, VpnClient};

type BoxError = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, name, listen, remote] = args.as_slice() else {
        return Err(
            "usage: tcp_proxy <profiles-dir> <profile> <listen-loopback-addr> <remote-addr>".into(),
        );
    };
    let listen: SocketAddr = listen.parse()?;
    let remote: SocketAddr = remote.parse()?;
    vpn_client::proxy::ensure_loopback(listen)?;

    let profile = Profile::load(&PathBuf::from(dir), name)?;
    let client = VpnClient::new();
    let session = Arc::new(
        client
            .connect(profile.into_connect_config()?, ConnectOptions::default())
            .await?,
    );
    let listener = TcpListener::bind(listen).await?;
    eprintln!("listening on {}", listener.local_addr()?);

    let mut relays = JoinSet::new();
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    loop {
        tokio::select! {
            _ = &mut ctrl_c => break,
            Some(_) = relays.join_next(), if !relays.is_empty() => {}
            accepted = listener.accept() => {
                let (mut local, peer) = accepted?;
                let session = Arc::clone(&session);
                relays.spawn(async move {
                    if let Err(e) = relay(&session, &mut local, remote).await {
                        eprintln!("{peer}: {e}");
                    }
                });
            }
        }
    }

    drop(listener);
    relays.shutdown().await;
    let Ok(session) = Arc::try_unwrap(session) else {
        unreachable!("every relay task has stopped");
    };
    session.disconnect().await?;
    Ok(())
}

async fn relay(
    session: &Session,
    local: &mut tokio::net::TcpStream,
    remote: SocketAddr,
) -> Result<(), BoxError> {
    let mut tunneled = session.tcp_connect(remote).await?;
    tokio::io::copy_bidirectional(local, &mut tunneled).await?;
    Ok(())
}
