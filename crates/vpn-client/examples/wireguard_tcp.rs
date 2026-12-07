//! Connects a WireGuard profile, sends `hello\n` over TCP and prints the reply.
//!
//! Usage: `cargo run --example wireguard_tcp -- <profiles-dir> <profile> <remote-addr>`

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_client::{ConnectOptions, Profile, VpnClient};

type BoxError = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, name, remote] = args.as_slice() else {
        return Err("usage: wireguard_tcp <profiles-dir> <profile> <remote-addr>".into());
    };
    let remote: SocketAddr = remote.parse()?;

    let profile = Profile::load(&PathBuf::from(dir), name)?;
    let client = VpnClient::new();
    let session = client
        .connect(profile.into_connect_config()?, ConnectOptions::default())
        .await?;
    eprintln!("connected {}", session.id());

    let result = exchange(&session, remote).await;
    session.disconnect().await?;
    let reply = result?;
    println!("received {} bytes", reply.len());
    println!("{}", String::from_utf8_lossy(&reply));
    Ok(())
}

/// Writes `hello\n` and reads up to 1 KiB of reply within 10 s.
async fn exchange(session: &vpn_client::Session, remote: SocketAddr) -> Result<Vec<u8>, BoxError> {
    let mut stream = session.tcp_connect(remote).await?;
    stream.write_all(b"hello\n").await?;
    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await??;
    buf.truncate(n);
    Ok(buf)
}
