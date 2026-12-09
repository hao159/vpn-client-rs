//! Two mock sessions with identical tunnel CIDRs reach two different in-process peers
//! at the same address. Runs offline.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_client::{
    ConnectConfig, ConnectOptions, MockBehavior, MockEngine, MockPeers, TunnelConfig, VpnClient,
};
use vpn_core::NetstackPackets;
use vpn_netstack::{NetStack, NetStackConfig};

type BoxError = Box<dyn std::error::Error>;

fn tunnel(address: &str) -> TunnelConfig {
    TunnelConfig {
        addresses: vec![address.parse().expect("valid network")],
        dns: Vec::new(),
        mtu: 1420,
        routes: Vec::new(),
    }
}

/// Peer stack at 10.0.0.1/24 that greets every connection on port 5432 with `banner`.
fn spawn_peer(mut peers: MockPeers, banner: &'static [u8]) {
    tokio::spawn(async move {
        let Some(ep) = peers.rx.recv().await else {
            return;
        };
        let packets = NetstackPackets {
            tx: ep.to_netstack,
            rx: ep.from_netstack,
        };
        let stack = NetStack::spawn(NetStackConfig::from_tunnel(&tunnel("10.0.0.1/24")), packets)
            .expect("spawn peer stack");
        let mut listener = stack.tcp_listen(5432).await.expect("listen");
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(banner).await;
            });
        }
    });
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let client = VpnClient::new();
    let peer: SocketAddr = "10.0.0.1:5432".parse()?;
    let mut sessions = Vec::new();
    for banner in [b"A", b"B"] {
        let (engine, peers) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: tunnel("10.0.0.2/24"),
            prompts: vec![],
        });
        spawn_peer(peers, banner);
        sessions.push(
            client
                .connect(ConnectConfig::Mock(engine), ConnectOptions::default())
                .await?,
        );
    }
    for session in &sessions {
        let mut stream = session.tcp_connect(peer).await?;
        let mut banner = [0u8; 1];
        stream.read_exact(&mut banner).await?;
        println!("{} -> {}", session.id(), char::from(banner[0]));
    }
    for session in sessions {
        session.disconnect().await?;
    }
    Ok(())
}
