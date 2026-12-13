//! Two ephemeral clients on one isolated stock SoftEther virtual hub.
#![cfg(all(feature = "sstp", target_os = "linux"))]

use std::{
    env,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::timeout;
use vpn_client::{Profile, ProfileSection, Session, SessionState, VpnClient};

async fn join(client: &VpnClient, label: &str) -> Session {
    let dir = env::current_dir().unwrap();
    let profile = Profile::load(&dir, label).unwrap();
    let ProfileSection::Sstp(section) = profile.section() else {
        panic!("wrong protocol");
    };
    assert_eq!(section.endpoint, SocketAddr::from(([127, 0, 0, 1], 5555)));
    let config = profile.into_connect_config().unwrap();
    eprintln!("phase: profile");
    let session = client.connect(config, Default::default()).await.unwrap();
    let info = session.tunnel_config();
    assert_eq!(info.addresses.len(), 1);
    let IpAddr::V4(lease) = info.addresses[0].addr() else {
        panic!("expected an IPv4 lease");
    };
    assert_eq!(&lease.octets()[..3], &[192, 168, 30]);
    assert_eq!(info.routes[0].to_string(), "192.168.30.0/24");
    assert_eq!(session.state(), SessionState::Connected);
    eprintln!("phase: negotiated");
    session
}

#[tokio::test]
#[ignore = "only in the disposable stock SSTP namespace"]
async fn softether_client_pair() {
    assert_eq!(env::var("VPNRS_STOCK_SSTP").as_deref(), Ok("1"));
    timeout(Duration::from_secs(75), async {
        let client = VpnClient::new();
        let first = join(&client, "one").await;
        let second = join(&client, "two").await;
        let a = SocketAddr::new(first.tunnel_config().addresses[0].addr(), 9021);
        let b = SocketAddr::new(second.tunnel_config().addresses[0].addr(), 9022);
        assert_ne!(a.ip(), b.ip());
        let from = first.udp_bind(a).unwrap();
        let to = second.udp_bind(b).unwrap();
        let mut message = [0; 128];
        getrandom::fill(&mut message).unwrap();
        let mut buf = [0; 256];
        from.send_to(&message, b).await.unwrap();
        let (n, peer) = timeout(Duration::from_secs(8), to.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(peer == a && buf[..n] == message);
        eprintln!("phase: forward");
        to.send_to(&buf[..n], a).await.unwrap();
        let (n, peer) = timeout(Duration::from_secs(8), from.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(peer == b && buf[..n] == message);
        eprintln!("phase: return");
        for session in [first, second] {
            assert_eq!(session.state(), SessionState::Connected);
            let watch = session.watch_state();
            session.disconnect().await.unwrap();
            assert_eq!(*watch.borrow(), SessionState::Disconnected);
        }
        assert!(client.sessions().is_empty());
        eprintln!("phase: disconnected");
    })
    .await
    .unwrap();
}
