//! Consumer side of the isolated, cross-language SSTP lab. No external target.
#![cfg(all(feature = "sstp", target_os = "linux"))]

use std::{
    env,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::{sleep, timeout};
use vpn_client::{Profile, ProfileSection, SessionState, VpnClient};

#[tokio::test]
#[ignore = "only via scripts/interop/sstp/run.sh; requires a fresh ephemeral peer"]
async fn scripted_go_peer() {
    let soak = match env::var("VPNRS_SSTP_LAB").as_deref() {
        Ok("smoke") => false,
        Ok("soak") => true,
        _ => panic!("missing test peer"),
    };
    timeout(Duration::from_secs(90), async {
        let dir = env::current_dir().unwrap();
        let profile = Profile::load(&dir, "fixture").unwrap();
        let ProfileSection::Sstp(section) = profile.section() else {
            panic!("expected SSTP");
        };
        assert_eq!(section.endpoint.ip(), IpAddr::from([127, 0, 0, 1]));
        let client = VpnClient::new();
        let session = client
            .connect(profile.into_connect_config().unwrap(), Default::default())
            .await
            .unwrap();
        let config = session.tunnel_config();
        assert_eq!(config.addresses[0].to_string(), "10.11.12.2/32");
        assert_eq!(config.mtu, 1400);
        assert_eq!(config.dns, [IpAddr::from([10, 11, 12, 1])]);
        assert_eq!(config.routes[0].to_string(), "10.11.12.1/32");
        let target = SocketAddr::from(([10, 11, 12, 1], 9000));
        let socket = session
            .udp_bind(SocketAddr::from(([10, 11, 12, 2], 9001)))
            .unwrap();
        // If the out-of-policy packet reaches the peer it fails the lab.
        socket
            .send_to(b"excluded", SocketAddr::from(([192, 0, 2, 1], 9000)))
            .await
            .unwrap();
        for round in 0..2 {
            if soak && round == 1 {
                // No clock manipulation: the peer requires our 60 s idle probe.
                sleep(Duration::from_secs(65)).await;
            }
            let mut data = [0; 512];
            getrandom::fill(&mut data).unwrap();
            socket.send_to(&data, target).await.unwrap();
            let mut reply = [0; 1024];
            let (n, source) = socket.recv_from(&mut reply).await.unwrap();
            assert_eq!(source, target);
            assert!(reply[..n] == data);
        }
        assert_eq!(session.state(), SessionState::Connected);
        let state = session.watch_state();
        session.disconnect().await.unwrap();
        assert_eq!(*state.borrow(), SessionState::Disconnected);
        assert!(client.sessions().is_empty());
    })
    .await
    .unwrap();
}
