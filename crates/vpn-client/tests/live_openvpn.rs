//! Live interop test against a stock OpenVPN 2.6 server; run via
//! `scripts/interop/run-m2.sh echo`.
//!
//! Ignored by default. Reads `VPNRS_OVPN_REMOTE` (ip:port), `VPNRS_OVPN_CA`,
//! `VPNRS_OVPN_CERT`, `VPNRS_OVPN_KEY` (paths; the key file must be mode 0600 on Unix),
//! `VPNRS_OVPN_EXPECTED_ADDR` and optionally `VPNRS_OVPN_MARKER`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use vpn_client::{
    ClientCert, ClientKey, ConnectConfig, ConnectOptions, OpenVpnConfig, ReconnectPolicy,
    SessionState, VpnClient,
};

#[path = "support/audit.rs"]
mod support;

use support::audit;

/// Echo service on the server's tunnel address.
const ECHO: &str = "10.208.0.1:7";

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set; see scripts/interop/run-m2.sh"))
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

/// Reads the client key, refusing a file readable by others.
fn read_key(path: &str) -> ClientKey {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .expect("key file")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "client key file must not be readable by others"
        );
    }
    ClientKey::from_pem(read(path))
}

#[tokio::test]
#[ignore = "needs a stock OpenVPN server; see scripts/interop/run-m2.sh echo"]
async fn live_openvpn_echo() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("vpn_openvpn=debug")
        .with_test_writer()
        .try_init();
    let remote: std::net::SocketAddr = env("VPNRS_OVPN_REMOTE")
        .parse()
        .expect("VPNRS_OVPN_REMOTE is ip:port");
    let config = OpenVpnConfig {
        remotes: vec![remote.to_string()],
        ca_pem: String::from_utf8(read(&env("VPNRS_OVPN_CA"))).unwrap(),
        client_cert: Some(ClientCert {
            cert_chain_pem: String::from_utf8(read(&env("VPNRS_OVPN_CERT"))).unwrap(),
            key: read_key(&env("VPNRS_OVPN_KEY")),
        }),
        user_auth: None,
        verify_x509_name: None,
        insecure_any_server_name: false,
        // Used only when the server pushes no tun-mtu.
        mtu: 1400,
        // openvpn's reneg-sec default.
        reneg_sec: Duration::from_secs(3600),
        control_auth: Default::default(),
    };
    let mut options = ConnectOptions::default();
    options.session.reconnect = ReconnectPolicy {
        max_attempts: 1,
        ..ReconnectPolicy::default()
    };
    options.session.connect_timeout = Duration::from_secs(15);

    audit(&format!("endpoint/{remote}"));
    audit("session-begin");
    let client = VpnClient::new();
    let started = Instant::now();
    let session = client
        .connect(ConnectConfig::OpenVpn(config), options)
        .await
        .expect("connect to the stock OpenVPN server");
    let handshake = started.elapsed();
    assert_eq!(session.state(), SessionState::Connected);
    let tunnel = session.tunnel_config();
    assert_eq!(
        tunnel.addresses,
        vec![env("VPNRS_OVPN_EXPECTED_ADDR").parse().unwrap()]
    );
    assert!(!tunnel.dns.is_empty(), "pushed DNS server");
    println!(
        "handshake {} ms; addresses {:?}; dns {:?}; mtu {}",
        handshake.as_millis(),
        tunnel.addresses,
        tunnel.dns,
        tunnel.mtu
    );

    let marker = std::env::var("VPNRS_OVPN_MARKER")
        .unwrap_or_else(|_| format!("vpnrs-m2-echo-{}", std::process::id()));
    let echo: SocketAddr = ECHO.parse().unwrap();
    let mut stream = timeout(Duration::from_secs(10), session.tcp_connect(echo))
        .await
        .expect("tcp connect in time")
        .expect("tcp connect through the tunnel");
    let line = format!("{marker}\n");
    stream.write_all(line.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while !got.ends_with(b"\n") {
        let n = timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("echo in time")
            .unwrap();
        assert!(n > 0, "echo closed early");
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, line.as_bytes(), "byte-for-byte echo");
    println!("tcp echo ok: {} bytes", got.len());
    drop(stream);

    let state = session.watch_state();
    session.disconnect().await.expect("clean disconnect");
    audit("session-end");
    assert_eq!(*state.borrow(), SessionState::Disconnected);
}
