//! Stock ocserv fixture. Only the disposable, network-isolated Linux job
//! supplies this test's one-use cookie, via stdin, never an environment value.
#![cfg(all(target_os = "linux", feature = "anyconnect"))]

use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use vpn_client::{AnyConnectConfig, ConnectConfig, ConnectOptions, VpnClient};
use zeroize::Zeroizing;

const SERVICE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const GATEWAY: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[tokio::test]
#[ignore = "only the isolated ci/ocserv-peer-lab runner can supply the fixture"]
async fn stock_ocserv_ipv4_echo() {
    assert_eq!(std::env::var("VPNRS_OCSERV_FIXTURE").as_deref(), Ok("1"));
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    assert!(
        status
            .lines()
            .any(|line| line == "CapEff:\t0000000000000000")
    );
    let user = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .unwrap();
    assert!(user.split_whitespace().skip(1).all(|v| v == "33"));
    let mut cookie = Zeroizing::new(Vec::with_capacity(4097));
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut cookie)
        .unwrap();
    assert!((1..=4096).contains(&cookie.len()));
    let cfg = AnyConnectConfig::new(
        SocketAddr::from((GATEWAY, 8443)),
        "ocserv.test",
        std::fs::read("/run/lab/ca.der").unwrap(),
        std::mem::take(&mut *cookie),
        vec!["192.0.2.7/32".parse().unwrap()],
    )
    .unwrap();
    eprintln!("fixture: configured");
    let client = VpnClient::new();
    timeout(Duration::from_secs(20), async {
        let session = client
            .connect(ConnectConfig::AnyConnect(cfg), ConnectOptions::default())
            .await
            .unwrap();
        eprintln!("fixture: connected");
        let tunnel = session.tunnel_config();
        assert_eq!(tunnel.addresses.len(), 1);
        let IpAddr::V4(local) = tunnel.addresses[0].addr() else {
            panic!("expected IPv4 lease")
        };
        assert_eq!(&local.octets()[..3], &[10, 217, 0]);
        assert!((576..=1406).contains(&tunnel.mtu));
        assert_eq!(tunnel.routes.len(), 1);
        assert_eq!(tunnel.routes[0].to_string(), "192.0.2.7/32");
        assert_eq!(tunnel.dns, [IpAddr::V4(SERVICE)]);
        eprintln!("fixture: policy");
        assert_eq!(
            session.resolve("echo.test").await.unwrap(),
            [IpAddr::V4(SERVICE)]
        );
        eprintln!("fixture: dns");
        let service = SocketAddr::from((SERVICE, 18080));
        let mut tcp = session.tcp_connect(service).await.unwrap();
        let mut msg = [0; 32];
        getrandom::fill(&mut msg).unwrap();
        tcp.write_all(&msg).await.unwrap();
        let mut received = [0; 32];
        tcp.read_exact(&mut received).await.unwrap();
        assert_eq!(received, msg);
        eprintln!("fixture: tcp");
        let udp = session.udp_bind("0.0.0.0:0".parse().unwrap()).unwrap();
        getrandom::fill(&mut msg).unwrap();
        assert_eq!(udp.send_to(&msg, service).await.unwrap(), msg.len());
        received.fill(0);
        assert_eq!(udp.recv_from(&mut received).await.unwrap(), (32, service));
        assert_eq!(received, msg);
        eprintln!("fixture: udp");
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
        eprintln!("fixture: disconnected");
    })
    .await
    .unwrap();
}
