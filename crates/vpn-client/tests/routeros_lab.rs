//! Live interop tests against a MikroTik RouterOS 7 server behind a simulated ISP
//! (`scripts/interop/routeros/README.md`).
//!
//! Every test is ignored and needs `VPNRS_ROUTEROS_PROFILES`, the directory that
//! `scripts/interop/routeros/lab.sh profiles` writes. Tests that read router state or
//! cut links also need `VPNRS_ROUTEROS_SSH_CONFIG`. A test passes only after real
//! traffic crossed the tunnel: TCP and UDP echo, HTTP and DNS to the LAN target.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use vpn_client::{
    ConnectConfig, ConnectOptions, Profile, ReconnectPolicy, Session, SessionState, VpnClient,
};
use vpn_core::SessionOptions;

/// The private LAN target behind VPN-LAB: echo on 7 (TCP and UDP), HTTP on 80, DNS on 53.
const TARGET: Ipv4Addr = Ipv4Addr::new(172, 30, 50, 10);
/// A name only the target's DNS server knows.
const TARGET_NAME: &str = "target.vpnrs.test";
/// The body the target's web server returns.
const TARGET_BODY: &str = "vpnrs-lab-target 172.30.50.10";
/// An Internet address outside every split-tunnel route.
const OUTSIDE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80);

fn profiles_dir() -> PathBuf {
    std::env::var_os("VPNRS_ROUTEROS_PROFILES")
        .map(PathBuf::from)
        .expect("set VPNRS_ROUTEROS_PROFILES; see scripts/interop/routeros/README.md")
}

fn config(name: &str) -> ConnectConfig {
    Profile::load(&profiles_dir(), name)
        .and_then(Profile::into_connect_config)
        .unwrap_or_else(|e| panic!("load profile {name}: {e}"))
}

/// One attempt with a short limit, for the checks that must fail.
fn one_attempt(limit: Duration) -> ConnectOptions {
    ConnectOptions {
        session: SessionOptions {
            connect_timeout: limit,
            reconnect: ReconnectPolicy {
                max_attempts: 1,
                initial_backoff: Duration::from_millis(100),
                max_backoff: Duration::from_millis(100),
            },
            ..SessionOptions::default()
        },
    }
}

async fn connect(name: &str) -> Session {
    VpnClient::new()
        .connect(config(name), ConnectOptions::default())
        .await
        .unwrap_or_else(|e| panic!("connect {name}: {e}"))
}

/// Runs a RouterOS command on `host` (`ips-lab`, `vpn-lab`, `lab-target`) and returns stdout.
fn lab(host: &str, command: &str) -> String {
    let config = std::env::var("VPNRS_ROUTEROS_SSH_CONFIG")
        .expect("set VPNRS_ROUTEROS_SSH_CONFIG for tests that read or change the lab");
    let out = Command::new("ssh")
        .args(["-F", &config, "-o", "BatchMode=yes", host, command])
        .output()
        .expect("run ssh");
    assert!(
        out.status.success(),
        "{host}: {command}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).replace('\r', "")
}

fn nonce() -> String {
    format!(
        "{:x}",
        std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_nanos()
    )
}

/// The host's routes, addresses, links and resolver configuration.
fn host_snapshot() -> String {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/interop/host-snapshot.sh"
    );
    let file = std::env::temp_dir().join(format!("vpnrs-routeros-snapshot-{}", nonce()));
    let status = Command::new(script)
        .arg(&file)
        .status()
        .expect("run host-snapshot.sh");
    assert!(status.success(), "host-snapshot.sh failed");
    let text = std::fs::read_to_string(&file).expect("read snapshot");
    let _ = std::fs::remove_file(&file);
    text
}

async fn tcp_echo(session: &Session, payload: &[u8]) -> Result<(), String> {
    let run = async {
        let mut stream = session
            .tcp_connect(SocketAddr::new(TARGET.into(), 7))
            .await
            .map_err(|e| e.to_string())?;
        let (mut rd, mut wr) = tokio::io::split(&mut stream);
        let send = async {
            wr.write_all(payload).await?;
            wr.flush().await
        };
        let mut back = vec![0u8; payload.len()];
        let (sent, read) = tokio::join!(send, rd.read_exact(&mut back));
        sent.map_err(|e| e.to_string())?;
        read.map_err(|e| e.to_string())?;
        if back == payload {
            Ok(())
        } else {
            Err("echo differs".to_owned())
        }
    };
    timeout(Duration::from_secs(30), run)
        .await
        .map_err(|_| "tcp echo timed out".to_owned())?
}

async fn udp_echo(session: &Session, payload: &[u8]) -> Result<(), String> {
    let socket = session
        .udp_bind("0.0.0.0:0".parse().unwrap())
        .map_err(|e| e.to_string())?;
    let peer = SocketAddr::new(TARGET.into(), 7);
    let mut buf = vec![0u8; 2048];
    // One lost datagram on a 1 Mbps CHR link is not a failure; three are.
    for _ in 0..3 {
        socket
            .send_to(payload, peer)
            .await
            .map_err(|e| e.to_string())?;
        if let Ok(Ok((n, from))) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf)).await
        {
            return if from == peer && &buf[..n] == payload {
                Ok(())
            } else {
                Err("udp reply differs".into())
            };
        }
    }
    Err("no udp echo".into())
}

async fn http_get(
    session: &Session,
    addr: SocketAddr,
    host: &str,
    path: &str,
) -> Result<String, String> {
    let run = async {
        let mut stream = session.tcp_connect(addr).await.map_err(|e| e.to_string())?;
        let request = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        stream
            .read_to_end(&mut body)
            .await
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&body).into_owned())
    };
    timeout(Duration::from_secs(20), run)
        .await
        .map_err(|_| "http timed out".to_owned())?
}

/// TCP, UDP, HTTP and DNS to the LAN target; panics with every failure listed.
async fn assert_lan_traffic(session: &Session, label: &str) {
    let mut failures = Vec::new();
    let marker = format!("{label}-{}\n", nonce());
    if let Err(e) = tcp_echo(session, marker.as_bytes()).await {
        failures.push(format!("tcp: {e}"));
    }
    if let Err(e) = udp_echo(session, marker.as_bytes()).await {
        failures.push(format!("udp: {e}"));
    }
    match http_get(
        session,
        SocketAddr::new(TARGET.into(), 80),
        "172.30.50.10",
        "/",
    )
    .await
    {
        Ok(reply) if reply.starts_with("HTTP/1.1 200") && reply.contains(TARGET_BODY) => {}
        Ok(reply) => failures.push(format!("http: {:?}", reply.lines().next())),
        Err(e) => failures.push(format!("http: {e}")),
    }
    match session.resolve(TARGET_NAME).await {
        Ok(addrs) if addrs.contains(&IpAddr::V4(TARGET)) => {}
        other => failures.push(format!("dns: {other:?}")),
    }
    assert!(failures.is_empty(), "{label}: {failures:?}");
}

/// A TCP connect that must not leave through the tunnel fails without a reply.
async fn assert_unrouted(session: &Session, addr: SocketAddr) {
    let result = timeout(Duration::from_secs(10), session.tcp_connect(addr)).await;
    assert!(!matches!(result, Ok(Ok(_))), "{addr} is reachable through a split tunnel");
}

/// The largest UDP payload that fits the tunnel MTU crosses intact; one byte more is refused.
async fn assert_mtu(session: &Session) {
    let mtu = usize::from(session.tunnel_config().mtu);
    let fits = vec![b'm'; mtu - 28];
    udp_echo(session, &fits)
        .await
        .unwrap_or_else(|e| panic!("udp at mtu {mtu}: {e}"));
    let socket = session.udp_bind("0.0.0.0:0".parse().unwrap()).unwrap();
    let too_big = vec![b'm'; mtu - 27];
    assert!(
        socket
            .send_to(&too_big, SocketAddr::new(TARGET.into(), 7))
            .await
            .is_err(),
        "a datagram over mtu {mtu} was sent"
    );
    // A TCP stream larger than many segments and the 1 Mbps limit's buffers.
    let bulk: Vec<u8> = (0..96 * 1024).map(|i| (i % 251) as u8).collect();
    tcp_echo(session, &bulk)
        .await
        .unwrap_or_else(|e| panic!("bulk tcp: {e}"));
}

/// A query for a fresh name reached the target's DNS server from the tunnel address.
async fn assert_dns_through_tunnel(session: &Session) {
    let name = format!("leak-{}.vpnrs.test", nonce());
    let _ = session.resolve(&name).await; // NXDOMAIN is the expected answer.
    let tunnel = session.tunnel_config().addresses[0].addr();
    let log = lab(
        "lab-target",
        &format!("journalctl -u dnsmasq --since -2min --no-pager | grep -F '{name}' || true"),
    );
    assert!(
        log.contains(&format!("from {tunnel}")),
        "the target's DNS server did not see {name} from {tunnel}: {log:?}"
    );
}

mod wireguard {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn split_tunnel_traffic_mtu_and_host_untouched() {
        let before = host_snapshot();
        let session = connect("wg-split").await;
        assert_lan_traffic(&session, "wg-split").await;
        assert_unrouted(&session, OUTSIDE).await;
        assert_unrouted(&session, "[2606:4700:4700::1111]:80".parse().unwrap()).await;
        assert_mtu(&session).await;
        assert_eq!(before, host_snapshot(), "the host changed while connected");
        session.disconnect().await.expect("disconnect");
        assert_eq!(before, host_snapshot(), "the host changed after disconnect");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn full_tunnel_reaches_the_internet_through_the_server() {
        let session = connect("wg-full").await;
        assert_lan_traffic(&session, "wg-full").await;
        // Any HTTP answer proves the round trip; 1.1.1.1 redirects plain HTTP to HTTPS.
        let reply = http_get(&session, OUTSIDE, "one.one.one.one", "/")
            .await
            .expect("internet via tunnel");
        assert!(
            reply.starts_with("HTTP/1."),
            "unexpected reply {:?}",
            reply.lines().next()
        );
        // RouterOS refreshes its connection list every few seconds.
        let query = ":put [:len [/ip firewall connection find src-address~\"^10.77.10.2\" dst-address~\"^1.1.1.1\" protocol=tcp]]";
        let mut tracked = false;
        for _ in 0..10 {
            if lab("vpn-lab", query).trim() != "0" {
                tracked = true;
                break;
            }
            sleep(Duration::from_secs(1)).await;
        }
        assert!(tracked, "VPN-LAB did not carry the Internet connection");
        match session.resolve("deb.debian.org").await {
            Ok(addrs) => assert!(!addrs.is_empty()),
            Err(e) => panic!("resolve through the tunnel's forwarding DNS: {e}"),
        }
        session.disconnect().await.expect("disconnect");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn preshared_key_and_dns_through_the_tunnel() {
        let session = connect("wg-psk").await;
        assert_lan_traffic(&session, "wg-psk").await;
        assert_dns_through_tunnel(&session).await;
        session.disconnect().await.expect("disconnect");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn wrong_preshared_key_and_unknown_key_are_refused() {
        for name in ["wg-wrong-psk", "wg-unknown-key"] {
            let started = Instant::now();
            let result = VpnClient::new()
                .connect(config(name), one_attempt(Duration::from_secs(8)))
                .await;
            assert!(result.is_err(), "{name} connected");
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "{name} took {:?}",
                started.elapsed()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn two_concurrent_sessions() {
        let (a, b) = tokio::join!(connect("wg-split"), connect("wg-psk"));
        let (ra, rb) = tokio::join!(
            assert_lan_traffic(&a, "concurrent-a"),
            assert_lan_traffic(&b, "concurrent-b")
        );
        let ((), ()) = (ra, rb);
        a.disconnect().await.expect("disconnect a");
        assert_lan_traffic(&b, "concurrent-b-after-a").await;
        b.disconnect().await.expect("disconnect b");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn keepalives_hold_an_idle_session() {
        let session = connect("wg-split").await;
        assert_lan_traffic(&session, "keepalive-start").await;
        let rx = || {
            lab(
                "vpn-lab",
                ":put [/interface wireguard peers get [find name=vpnrs-a] rx]",
            )
            .trim()
            .parse::<u64>()
            .unwrap()
        };
        let before = rx();
        sleep(Duration::from_secs(40)).await;
        let after = rx();
        // 40 s idle with a 15 s keepalive: at least two 32-byte keepalives reached the server.
        assert!(
            after >= before + 64,
            "server received {} bytes while idle",
            after - before
        );
        assert_eq!(session.state(), SessionState::Connected);
        assert_lan_traffic(&session, "keepalive-end").await;
        session.disconnect().await.expect("disconnect");
    }

    /// Cuts VPN-LAB's PPPoE WAN for `VPNRS_ROUTEROS_CUT_SECS` (default 20) and checks
    /// that the same session carries traffic again once the link is back.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn survives_a_pppoe_wan_outage() {
        let cut = Duration::from_secs(
            std::env::var("VPNRS_ROUTEROS_CUT_SECS").map_or(20, |v| v.parse().unwrap()),
        );
        let session = VpnClient::new()
            .connect_rebinding(config("wg-split"), ConnectOptions::default())
            .await
            .expect("connect");
        assert_lan_traffic(&session, "outage-before").await;
        lab("vpn-lab", "/interface disable pppoe-wan");
        sleep(cut).await;
        assert!(
            tcp_echo(&session, b"during\n").await.is_err(),
            "traffic crossed a cut WAN"
        );
        lab("vpn-lab", "/interface enable pppoe-wan");
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if tcp_echo(&session, b"after\n").await.is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no traffic 90 s after the WAN came back"
            );
            sleep(Duration::from_secs(2)).await;
        }
        assert_lan_traffic(&session, "outage-after").await;
        session.disconnect().await.expect("disconnect");
    }
}
