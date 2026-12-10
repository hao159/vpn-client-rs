//! Live interop test against the lab's strongSwan 6.0.1 gateway; run via
//! `scripts/interop/run-m3.sh echo`.
//!
//! Ignored by default. Reads `VPNRS_IPSEC_GATEWAY` (ip:port), `VPNRS_IPSEC_CA` (path),
//! `VPNRS_IPSEC_GATEWAY_ID`, `VPNRS_IPSEC_EAP_ID`, `VPNRS_IPSEC_PASSWORD_FILE` (path;
//! mode 0600 on Unix; the password is never printed), `VPNRS_IPSEC_EXPECTED_ADDR` and
//! `VPNRS_IPSEC_MARKER`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use vpn_client::{
    ConnectConfig, ConnectOptions, EapPassword, IpsecConfig, ReconnectPolicy, SessionState,
    VpnClient,
};

#[path = "support/audit.rs"]
mod support;

use support::audit;

/// TCP echo service on the gateway's inner address.
const ECHO: &str = "10.209.0.1:7";

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set; see scripts/interop/run-m3.sh"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

/// Reads the EAP password, refusing a file readable by others.
fn read_password(path: &str) -> EapPassword {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .expect("password file")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "EAP password file must not be readable by others"
        );
    }
    EapPassword::new(read(path).trim_end().to_owned())
}

#[tokio::test]
#[ignore = "needs the lab strongSwan gateway; see scripts/interop/run-m3.sh echo"]
async fn live_ipsec_echo() {
    // The engine logs attempts, COOKIEs and the KE retry at debug level.
    let _ = tracing_subscriber::fmt()
        .with_env_filter("vpn_ipsec=debug")
        .with_test_writer()
        .try_init();
    let config = IpsecConfig {
        gateway: env("VPNRS_IPSEC_GATEWAY")
            .parse()
            .expect("VPNRS_IPSEC_GATEWAY is ip:port"),
        ca_pem: read(&env("VPNRS_IPSEC_CA")),
        gateway_id: env("VPNRS_IPSEC_GATEWAY_ID"),
        eap_identity: env("VPNRS_IPSEC_EAP_ID"),
        eap_password: read_password(&env("VPNRS_IPSEC_PASSWORD_FILE")),
        // The engine's default MTU, which leaves room for ESP-in-UDP overhead.
        mtu: 1400,
        dpd_interval: Duration::from_secs(30),
        ..IpsecConfig::default()
    };
    let mut options = ConnectOptions::default();
    options.session.reconnect = ReconnectPolicy {
        max_attempts: 1,
        ..ReconnectPolicy::default()
    };
    options.session.connect_timeout = Duration::from_secs(15);

    audit(&format!("endpoint/{}", config.gateway));
    audit("session-begin");
    let client = VpnClient::new();
    let started = Instant::now();
    let session = client
        .connect(ConnectConfig::Ipsec(config), options)
        .await
        .expect("connect to the lab gateway");
    let handshake = started.elapsed();
    assert_eq!(session.state(), SessionState::Connected);
    let tunnel = session.tunnel_config();
    assert_eq!(
        tunnel.addresses,
        vec![env("VPNRS_IPSEC_EXPECTED_ADDR").parse().unwrap()]
    );
    assert!(!tunnel.dns.is_empty(), "DNS from the configuration reply");
    println!(
        "handshake {} ms; addresses {:?}; dns {:?}; mtu {}; routes {:?}",
        handshake.as_millis(),
        tunnel.addresses,
        tunnel.dns,
        tunnel.mtu,
        tunnel.routes
    );

    let marker = env("VPNRS_IPSEC_MARKER");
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
    // The DELETE on exit is fire-and-forget; give the gateway a moment before the runner
    // checks that no SA is left.
    tokio::time::sleep(Duration::from_millis(500)).await;
}
