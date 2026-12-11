//! Connects a WireGuard profile, resolves a name with the tunnel's DNS servers (the
//! profile's `dns` list), then sends one UDP datagram through the tunnel and prints the
//! reply.
//!
//! Usage: `cargo run --example udp_dns -- <profiles-dir> <profile> <name> <udp-remote-addr>`

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use vpn_client::{ConnectOptions, Profile, Session, VpnClient};

type BoxError = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, profile, name, remote] = args.as_slice() else {
        return Err("usage: udp_dns <profiles-dir> <profile> <name> <udp-remote-addr>".into());
    };
    let remote: SocketAddr = remote.parse()?;

    let profile = Profile::load(&PathBuf::from(dir), profile)?;
    let session = VpnClient::new()
        .connect(profile.into_connect_config()?, ConnectOptions::default())
        .await?;

    let result = run(&session, name, remote).await;
    session.disconnect().await?;
    result
}

async fn run(session: &Session, name: &str, remote: SocketAddr) -> Result<(), BoxError> {
    // Only the session's tunnel DNS servers are asked; the host resolver is never used.
    let addresses = session.resolve(name).await?;
    println!("{name}: {addresses:?}");

    // `0.0.0.0:0` binds the tunnel's IPv4 address and an ephemeral port.
    let socket = session.udp_bind("0.0.0.0:0".parse()?)?;
    socket.send_to(b"ping", remote).await?;
    let mut buf = [0u8; 1500];
    let (n, from) =
        tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await??;
    println!("{n} bytes from {from}");
    Ok(())
}
