//! The non-ignored test never sends traffic. The actual peer requires the
//! software-emulated Linux guest and disposable, per-boot credentials.
#![cfg(feature = "l2tp-lab")]

use rustls::pki_types::PrivateKeyDer;
use vpn_client::{ConnectOptions, Error, IpsecConfig, L2tpLabAuth, L2tpLabGateway, VpnClient};

#[tokio::test]
async fn public_l2tp_refuses_ordinary_hosts() {
    let client = VpnClient::new();
    let auth = L2tpLabAuth {
        identity: "anonymous".into(),
        server: L2tpLabGateway {
            name: "auth.test".into(),
            ca: vec![].into(),
        },
        chain: vec![],
        private_key: PrivateKeyDer::Pkcs8(vec![].into()),
    };
    let config = IpsecConfig {
        gateway: "192.0.2.5:4500".into(),
        gateway_id: "gateway.lab.test".into(),
        ..Default::default()
    };
    let result = client
        .connect_l2tp_lab(config, auth, ConnectOptions::default())
        .await;
    assert!(matches!(
        result,
        Err(Error::Vpn(vpn_core::VpnError::Unsupported(
            "isolated L2TP guest required"
        )))
    ));
    assert!(client.sessions().is_empty());
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "offline Linux guest with stock strongSwan and scripted LNS only"]
async fn public_l2tp_lab_session() {
    use std::{
        fs,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        os::unix::fs::PermissionsExt,
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vpn_client::{EapPassword, SessionState};
    assert_eq!(std::env::var("VPNRS_L2TP_GUEST").as_deref(), Ok("1"));
    assert!(
        fs::read_to_string("/proc/cmdline")
            .unwrap()
            .split_ascii_whitespace()
            .any(|p| p == "vpnrs.lab=l2tp")
    );
    for f in ["/run/client/pass", "/run/client/key.der"] {
        assert_eq!(fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let config = IpsecConfig {
        gateway: "192.0.2.5:4500".into(),
        ca_pem: fs::read_to_string("/run/client/ca.crt").unwrap(),
        gateway_id: "gateway.lab.test".into(),
        eap_identity: "vpnrs@lab.test".into(),
        eap_password: Some(EapPassword::new(
            fs::read_to_string("/run/client/pass").unwrap(),
        )),
        ..Default::default()
    };
    let ppp = L2tpLabAuth {
        identity: "anonymous".into(),
        server: L2tpLabGateway {
            name: "auth.test".into(),
            ca: fs::read("/run/client/ca.der").unwrap().into(),
        },
        chain: vec![fs::read("/run/client/client.der").unwrap().into()],
        private_key: PrivateKeyDer::try_from(fs::read("/run/client/key.der").unwrap()).unwrap(),
    };
    let client = VpnClient::new();
    let mut options = ConnectOptions::default();
    options.session.connect_timeout = Duration::from_secs(30);
    let cancel = options.session.cancel.clone();
    let lab = client.connect_l2tp_lab(config, ppp, options).await.unwrap();
    let session = lab.session();
    assert_eq!(client.sessions(), vec![session.id()]);
    assert_eq!(session.state(), SessionState::Connected);
    eprintln!("l2tp: child confirmed");
    let local = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let tunnel = session.tunnel_config();
    assert_eq!(tunnel.addresses, [ipnet::IpNet::from(local)]);
    assert_eq!(tunnel.routes, [ipnet::IpNet::from(peer)]);
    assert_eq!(tunnel.dns, [peer]);
    assert_eq!(tunnel.mtu, 1024);
    eprintln!("l2tp: mutual PPP and IPCP");
    tokio::time::timeout(Duration::from_secs(22), async {
        let udp = session.udp_bind(SocketAddr::new(local, 9100)).unwrap();
        let mut bytes = [0; 996];
        getrandom::fill(&mut bytes).unwrap();
        let endpoint = SocketAddr::new(peer, 9000);
        udp.send_to(&bytes, endpoint).await.unwrap();
        let mut received = [0; 1024];
        assert_eq!(udp.recv_from(&mut received).await.unwrap(), (996, endpoint));
        assert_eq!(received[..996], bytes);
        if std::env::var("VPNRS_L2TP_TEST_CANCEL").as_deref() == Ok("2") {
            lab.rekey_child().await.unwrap();
            assert!(matches!(
                lab.rekey_child().await,
                Err(Error::Vpn(vpn_core::VpnError::Unsupported(_)))
            ));
            assert_eq!(session.state(), SessionState::Connected);
            eprintln!("l2tp: PFS child and old DELETE acknowledged");
        }
        // The guest LNS rejects teardown unless both LCP directions were exercised.
        tokio::time::sleep(Duration::from_millis(6500)).await;
        let records = session.resolve("echo.test").await.unwrap();
        assert_eq!(records, [peer]);
        eprintln!("l2tp: DNS after idle");
        let mut tcp = session
            .tcp_connect(SocketAddr::new(records[0], 9000))
            .await
            .unwrap();
        let mut payload = [0; 4096];
        getrandom::fill(&mut payload).unwrap();
        tcp.write_all(&payload).await.unwrap();
        let mut echo = [0; 4096];
        tcp.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, payload);
        eprintln!("l2tp: UDP and TCP echoed");
    })
    .await
    .unwrap();
    if std::env::var("VPNRS_L2TP_TEST_CANCEL").as_deref() == Ok("2") {
        cancel.cancel();
        assert!(session.udp_bind(SocketAddr::new(local, 9101)).is_err());
        assert!(session.resolve("echo.test").await.is_err());
        eprintln!("l2tp: cancelled session fenced");
    }
    lab.disconnect().await.unwrap();
    assert!(client.sessions().is_empty());
    eprintln!("l2tp: protected StopCCN and IKE DELETE");
}
