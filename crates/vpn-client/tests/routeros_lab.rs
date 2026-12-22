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
    ConnectConfig, ConnectOptions, LegacyMechanism, Profile, ReconnectPolicy, Session,
    SessionEvent, SessionState, VpnClient,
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

/// Engine logs on the test writer, filtered by `RUST_LOG` (default `warn`).
fn tracing() {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_test_writer()
        .try_init();
}

async fn connect(name: &str) -> Session {
    tracing();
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

/// The legacy mechanisms a session of `profile` reports, in order.
async fn legacy_warnings(profile: &str) -> Vec<LegacyMechanism> {
    let mut session = connect(profile).await;
    let mut events = session.take_events().expect("events");
    session.disconnect().await.expect("disconnect");
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let SessionEvent::SecurityWarning(warning) = event {
            println!("{profile}: {warning}");
            seen.push(warning.mechanism);
        }
    }
    seen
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
    // One lost datagram on a 1 Mbps CHR link is not a failure; three are.
    udp_echo_within(session, payload, 3).await.map(|_| ())
}

/// Sends `payload` to the UDP echo service until it comes back intact, at most `tries`
/// times; the number of datagrams lost before that.
async fn udp_echo_within(session: &Session, payload: &[u8], tries: u32) -> Result<u32, String> {
    let socket = session
        .udp_bind("0.0.0.0:0".parse().unwrap())
        .map_err(|e| e.to_string())?;
    let peer = SocketAddr::new(TARGET.into(), 7);
    let mut buf = vec![0u8; 2048];
    for lost in 0..tries {
        socket
            .send_to(payload, peer)
            .await
            .map_err(|e| e.to_string())?;
        if let Ok(Ok((n, from))) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await
        {
            return if from == peer && &buf[..n] == payload {
                Ok(lost)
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
    assert!(
        !matches!(result, Ok(Ok(_))),
        "{addr} is reachable through a split tunnel"
    );
}

/// The largest UDP payload that fits the tunnel MTU crosses intact; one byte more is refused.
///
/// The path from the test host to the lab carries 1420 bytes, less than such a datagram
/// needs once encapsulated. The gateway and the target each learn that from an ICMP error
/// that costs them one datagram, and forget it after ten minutes, so the first datagrams
/// may be lost. Once the path is known, a datagram gets a single retry.
async fn assert_mtu(session: &Session) {
    let mtu = usize::from(session.current_tunnel_config().mtu);
    let fits = vec![b'm'; mtu - 28];
    let lost = udp_echo_within(session, &fits, 6)
        .await
        .unwrap_or_else(|e| panic!("udp at mtu {mtu}: {e}"));
    println!("udp at mtu {mtu}: {lost} datagrams lost while the path MTU was learned");
    for _ in 0..5 {
        udp_echo_within(session, &fits, 2)
            .await
            .unwrap_or_else(|e| panic!("udp at mtu {mtu} on a known path: {e}"));
    }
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
    let tunnel = session.current_tunnel_config().addresses[0].addr();
    let log = lab(
        "lab-target",
        &format!("journalctl -u dnsmasq --since -2min --no-pager | grep -F '{name}' || true"),
    );
    assert!(
        log.contains(&format!("from {tunnel}")),
        "the target's DNS server did not see {name} from {tunnel}: {log:?}"
    );
}

/// Split tunnel: LAN traffic, nothing else routed, MTU, DNS through the tunnel, and a
/// host that never changes.
async fn split_suite(profile: &str) {
    let before = host_snapshot();
    let session = connect(profile).await;
    assert_lan_traffic(&session, profile).await;
    assert_unrouted(&session, OUTSIDE).await;
    assert_unrouted(&session, "[2606:4700:4700::1111]:80".parse().unwrap()).await;
    assert_mtu(&session).await;
    assert_dns_through_tunnel(&session).await;
    assert_eq!(before, host_snapshot(), "the host changed while connected");
    session.disconnect().await.expect("disconnect");
    assert_eq!(before, host_snapshot(), "the host changed after disconnect");
}

/// Each profile fails one short attempt; returns the errors for the caller to check.
async fn refused(profiles: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    tracing();
    for name in profiles {
        let started = Instant::now();
        let result = VpnClient::new()
            .connect(config(name), one_attempt(Duration::from_secs(10)))
            .await;
        let err = match result {
            Ok(session) => {
                let _ = session.disconnect().await;
                panic!("{name} connected");
            }
            Err(e) => e.to_string(),
        };
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "{name} took {:?}",
            started.elapsed()
        );
        eprintln!("{name}: {err}");
        errors.push(err);
    }
    errors
}

/// An idle session stays connected for `secs` and still carries traffic.
async fn idle(profile: &str, secs: u64) {
    let session = connect(profile).await;
    assert_lan_traffic(&session, "idle-start").await;
    sleep(Duration::from_secs(secs)).await;
    assert_eq!(session.state(), SessionState::Connected);
    assert_lan_traffic(&session, "idle-end").await;
    session.disconnect().await.expect("disconnect");
}

/// Cuts VPN-LAB's PPPoE WAN for `VPNRS_ROUTEROS_CUT_SECS` (default 20) and checks that
/// the same rebinding session carries traffic again within `recover` of the link's return.
async fn wan_outage(profile: &str, recover: Duration) {
    let cut = Duration::from_secs(
        std::env::var("VPNRS_ROUTEROS_CUT_SECS").map_or(20, |v| v.parse().unwrap()),
    );
    let mut session = VpnClient::new()
        .connect_rebinding(config(profile), ConnectOptions::default())
        .await
        .expect("connect");
    let mut events = session.take_events().expect("events");
    assert_lan_traffic(&session, "outage-before").await;
    lab("vpn-lab", "/interface disable pppoe-wan");
    sleep(cut).await;
    let during = tcp_echo(&session, b"during\n").await;
    lab("vpn-lab", "/interface enable pppoe-wan");
    assert!(during.is_err(), "traffic crossed a cut WAN");
    let deadline = Instant::now() + recover;
    while tcp_echo(&session, b"after\n").await.is_err() {
        assert!(
            Instant::now() < deadline,
            "no traffic {recover:?} after the WAN came back; state {:?}",
            session.state()
        );
        sleep(Duration::from_secs(2)).await;
    }
    assert_lan_traffic(&session, "outage-after").await;
    while let Ok(event) = events.try_recv() {
        eprintln!("{profile} event: {event:?}");
    }
    session.disconnect().await.expect("disconnect");
}

mod wireguard {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn split_tunnel_traffic_mtu_and_host_untouched() {
        split_suite("wg-split").await;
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
        refused(&["wg-wrong-psk", "wg-unknown-key"]).await;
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

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn survives_a_pppoe_wan_outage() {
        wan_outage("wg-split", Duration::from_secs(90)).await;
    }
}

#[cfg(feature = "openvpn")]
mod openvpn {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn split_tunnel_traffic_mtu_and_host_untouched() {
        split_suite("ovpn-split").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn pushed_redirect_gateway_is_refused() {
        let errors = refused(&["ovpn-full"]).await;
        assert!(errors[0].contains("redirect-gateway"), "{errors:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn wrong_password_and_untrusted_server_are_refused() {
        refused(&["ovpn-wrong-password", "ovpn-rogue-ca", "ovpn-wrong-name"]).await;
    }

    /// RouterOS needs both legacy mechanisms; each is refused without its own opt-in, and
    /// both are reported when used.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn legacy_mechanisms_need_their_opt_ins_and_are_reported() {
        let errors = refused(&["ovpn-strict", "ovpn-ems-only"]).await;
        assert!(errors[0].contains("ExtendedMasterSecret"), "{errors:?}");
        assert!(
            errors[1].contains("openvpn-tls1-prf-data-keys"),
            "{errors:?}"
        );
        assert_eq!(
            legacy_warnings("ovpn-split").await,
            [
                LegacyMechanism::OpenVpnTls12WithoutEms,
                LegacyMechanism::OpenVpnTls1PrfDataKeys
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn two_concurrent_sessions() {
        let (a, b) = tokio::join!(connect("ovpn-split"), connect("ovpn-split"));
        assert_ne!(a.tunnel_config().addresses, b.tunnel_config().addresses);
        let (ra, rb) = tokio::join!(
            assert_lan_traffic(&a, "ovpn-a"),
            assert_lan_traffic(&b, "ovpn-b")
        );
        let ((), ()) = (ra, rb);
        a.disconnect().await.expect("disconnect a");
        assert_lan_traffic(&b, "ovpn-b-after-a").await;
        b.disconnect().await.expect("disconnect b");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn idle_session_stays_up() {
        idle("ovpn-split", 75).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn survives_a_pppoe_wan_outage() {
        wan_outage("ovpn-split", Duration::from_secs(180)).await;
    }
}

#[cfg(feature = "ipsec")]
mod ipsec {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn split_tunnel_traffic_mtu_and_host_untouched() {
        split_suite("ipsec-split").await;
    }

    /// With a tunnel MTU that fits the path once encapsulated, no datagram is lost even
    /// when neither the gateway nor the target knows the path yet.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn a_tunnel_mtu_that_fits_the_path_loses_nothing() {
        tracing();
        let ConnectConfig::Ipsec(mut config) = config("ipsec-split") else {
            panic!("not an IPsec profile")
        };
        config.mtu = 1350;
        let session = VpnClient::new()
            .connect(ConnectConfig::Ipsec(config), ConnectOptions::default())
            .await
            .expect("connect");
        lab("lab-target", "ip route flush cache");
        for i in 0..20 {
            let lost = udp_echo_within(&session, &[b'p'; 1350 - 28], 1).await;
            assert_eq!(lost, Ok(0), "datagram {i}");
        }
        let learned = lab("lab-target", "ip route show cache");
        assert!(
            !learned.contains("mtu"),
            "the path was too narrow: {learned}"
        );
        session.disconnect().await.expect("disconnect");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn wrong_password_and_untrusted_gateway_are_refused() {
        refused(&["ipsec-wrong-password", "ipsec-rogue-ca", "ipsec-wrong-id"]).await;
    }

    /// EAP-TLS through the gateway's RADIUS server, whose certificate is checked apart from
    /// the gateway's.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn eap_tls_carries_traffic_and_reports_no_legacy_mechanism() {
        split_suite("ipsec-eap-tls").await;
        assert_eq!(legacy_warnings("ipsec-eap-tls").await, []);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn eap_tls_refuses_bad_clients_and_unproven_authentication_servers() {
        refused(&[
            "ipsec-eap-tls-rogue-client",
            "ipsec-eap-tls-expired-client",
            "ipsec-eap-tls-wrong-server",
            "ipsec-eap-tls-rogue-server",
        ])
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn a_pre_shared_key_needs_its_opt_in_and_carries_traffic() {
        let strict = Profile::load(&profiles_dir(), "ipsec-psk-strict")
            .and_then(Profile::into_connect_config)
            .expect_err("a pre-shared key without the opt-in is refused");
        assert!(strict.to_string().contains("ike-preshared-key"), "{strict}");
        split_suite("ipsec-psk").await;
        assert_eq!(
            legacy_warnings("ipsec-psk").await,
            [LegacyMechanism::IkePresharedKey]
        );
        refused(&["ipsec-psk-wrong", "ipsec-psk-wrong-id"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn idle_session_stays_up() {
        idle("ipsec-split", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn survives_a_pppoe_wan_outage() {
        wan_outage("ipsec-split", Duration::from_secs(120)).await;
    }
}

#[cfg(feature = "sstp")]
mod sstp {
    use super::*;

    /// RouterOS authenticates SSTP users with PAP, CHAP or MS-CHAP only: an EAP-TLS
    /// connection must end with a clear refusal, never fall back to a password.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn eap_tls_connection_refuses_an_mschap_only_server() {
        let errors = refused(&["sstp-eap-tls"]).await;
        assert!(errors[0].contains("EAP"), "{errors:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn split_tunnel_traffic_mtu_and_host_untouched() {
        split_suite("sstp-split").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn mschapv2_needs_its_opt_in_and_is_reported() {
        let strict = Profile::load(&profiles_dir(), "sstp-strict")
            .and_then(Profile::into_connect_config)
            .expect_err("MS-CHAPv2 without the opt-in is refused");
        assert!(strict.to_string().contains("ppp-mschapv2"), "{strict}");
        assert_eq!(
            legacy_warnings("sstp-split").await,
            [LegacyMechanism::PppMschapv2]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn wrong_password_and_untrusted_server_are_refused() {
        refused(&["sstp-wrong-password", "sstp-rogue-ca", "sstp-wrong-name"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn idle_session_stays_up() {
        idle("sstp-split", 75).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn survives_a_pppoe_wan_outage() {
        wan_outage("sstp-split", Duration::from_secs(180)).await;
    }
}

/// L2TP in an IKEv2 transport-mode child, with NAT on both sides of the path. RouterOS has
/// only MS-CHAPv2 for its PPP users, so the profiles opt in to it.
#[cfg(feature = "l2tp")]
mod l2tp {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn ikev2_transport_through_nat_carries_traffic() {
        split_suite("l2tp-ike2").await;
        assert_eq!(
            legacy_warnings("l2tp-ike2").await,
            [
                LegacyMechanism::IkePresharedKey,
                LegacyMechanism::PppMschapv2
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn wrong_secrets_are_refused() {
        refused(&["l2tp-ike2-wrong-password", "l2tp-ike2-wrong-psk"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn ikev1_transport_through_nat_carries_traffic() {
        split_suite("l2tp-ike1").await;
        assert_eq!(
            legacy_warnings("l2tp-ike1").await,
            [
                LegacyMechanism::IkeV1,
                LegacyMechanism::IkePresharedKey,
                LegacyMechanism::PppMschapv2
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn ikev1_wrong_secrets_are_refused() {
        refused(&["l2tp-ike1-wrong-password", "l2tp-ike1-wrong-psk"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn idle_session_stays_up() {
        // Long enough for an L2TP Hello, an LCP echo and a dead peer detection exchange.
        // The profiles use different L2TP ports: the gateway sees both clients at one
        // address, and with one port between them the newer session would silence the older.
        tokio::join!(idle("l2tp-ike2", 75), idle("l2tp-ike1", 75));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn survives_a_pppoe_wan_outage() {
        wan_outage("l2tp-ike2", Duration::from_secs(180)).await;
    }
}

/// All protocols at once: what happens to live traffic when keys or the path change.
#[cfg(all(
    feature = "wireguard",
    feature = "openvpn",
    feature = "ipsec",
    feature = "sstp",
    feature = "l2tp"
))]
mod together {
    use super::*;

    const PROFILES: [&str; 6] = [
        "wg-split",
        "ovpn-split",
        "ipsec-split",
        "sstp-split",
        "l2tp-ike2",
        "l2tp-ike1",
    ];

    /// Short IPsec lifetimes on the lab objects, put back when dropped.
    #[cfg(feature = "testing")]
    struct ShortLifetimes;

    #[cfg(feature = "testing")]
    impl ShortLifetimes {
        fn set() -> Self {
            Self::apply("1m", "2m");
            Self
        }

        fn apply(child: &str, ike: &str) {
            lab(
                "vpn-lab",
                &format!(
                    "/ip ipsec proposal set [find name~\"^vpnrs-\"] lifetime={child}; \
                     /ip ipsec profile set [find name~\"^vpnrs-\"] lifetime={ike}"
                ),
            );
        }
    }

    #[cfg(feature = "testing")]
    impl Drop for ShortLifetimes {
        fn drop(&mut self) {
            Self::apply("30m", "1h");
        }
    }

    /// The SPIs of every ESP SA the gateway holds.
    #[cfg(feature = "testing")]
    fn spis() -> Vec<String> {
        let list = lab(
            "vpn-lab",
            ":foreach i in=[/ip ipsec installed-sa find] do={:put [/ip ipsec installed-sa get $i spi]}",
        );
        list.split_whitespace().map(str::to_owned).collect()
    }

    /// Echoes over TCP and UDP about once a second until `until`; the rounds done and the
    /// datagrams lost. Every TCP echo must succeed.
    #[cfg(feature = "testing")]
    async fn steady(session: &Session, name: &str, until: Instant) -> (u32, u32) {
        let (mut rounds, mut lost) = (0, 0);
        while Instant::now() < until {
            let marker = format!("{name}-{rounds}\n");
            tcp_echo(session, marker.as_bytes())
                .await
                .unwrap_or_else(|e| panic!("{name} round {rounds}: tcp: {e}"));
            lost += udp_echo_within(session, marker.as_bytes(), 3)
                .await
                .unwrap_or_else(|e| panic!("{name} round {rounds}: udp: {e}"));
            rounds += 1;
            sleep(Duration::from_secs(1)).await;
        }
        (rounds, lost)
    }

    /// One TCP echo a second until `until` while this client replaces its ESP SAs after
    /// `child` and its IKE SA after `ike`. A profile has no setting for lifetimes.
    #[cfg(feature = "testing")]
    async fn client_rekeys(name: &str, child: u64, ike: u64, until: Instant) {
        let (child, ike) = (Duration::from_secs(child), Duration::from_secs(ike));
        let engine: std::sync::Arc<dyn vpn_core::VpnEngine> = match config(name) {
            ConnectConfig::L2tp(config) => std::sync::Arc::new(
                vpn_ipsec::L2tpEngine::new(config)
                    .unwrap()
                    .with_test_lifetimes(child, ike),
            ),
            ConnectConfig::Ipsec(config) => std::sync::Arc::new(
                vpn_ipsec::IpsecEngine::new(config)
                    .unwrap()
                    .with_test_lifetimes(child, ike)
                    .unwrap(),
            ),
            _ => panic!("{name} has no IPsec SAs"),
        };
        let mut session = vpn_core::TunnelSession::connect(engine, SessionOptions::default())
            .await
            .unwrap_or_else(|e| panic!("connect {name}: {e}"));
        let settings = vpn_netstack::NetStackConfig::from_tunnel(session.tunnel_config());
        let packets = session.take_packets().unwrap();
        let stack = vpn_netstack::NetStack::spawn(settings, packets).unwrap();
        let mut rounds = 0;
        while Instant::now() < until {
            let echo = async {
                let target = SocketAddr::new(TARGET.into(), 7);
                let mut stream = stack.tcp_connect(target).await.expect("tcp connect");
                stream.write_all(b"rekey").await.unwrap();
                let mut back = [0; 5];
                stream.read_exact(&mut back).await.unwrap();
                assert_eq!(&back, b"rekey");
            };
            timeout(Duration::from_secs(20), echo)
                .await
                .unwrap_or_else(|_| panic!("{name} round {rounds} timed out"));
            rounds += 1;
            sleep(Duration::from_secs(1)).await;
        }
        println!("{name}: {rounds} rounds");
        assert_eq!(session.state(), SessionState::Connected);
        stack.shutdown().await;
        session.disconnect().await.expect("disconnect");
    }

    /// Two and a half minutes of traffic while every protocol replaces its keys: WireGuard
    /// after two minutes, OpenVPN every 40 s and the ESP SAs every minute. RouterOS starts
    /// the IKEv2 ones and leaves the IKEv1 ones to the client. No session reconnects.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; shortens its IPsec lifetimes for a while"]
    async fn rekeys_do_not_disturb_traffic() {
        tracing();
        let _restore = ShortLifetimes::set();
        let mut sessions = Vec::new();
        for name in PROFILES.into_iter().filter(|name| *name != "l2tp-ike1") {
            let connect = async || {
                let mut config = config(name);
                if let ConnectConfig::OpenVpn(config) = &mut config {
                    config.reneg_sec = Duration::from_secs(40);
                }
                let client = VpnClient::new();
                client.connect(config, ConnectOptions::default()).await
            };
            // Right after a change to the router's IPsec profile, one new IKEv2 flow
            // sometimes gets no answer at all; the next flow is answered.
            let connected = match connect().await {
                Err(e) if e.to_string().contains("handshake timed out") => {
                    println!("connect {name}: {e}; once more");
                    connect().await
                }
                other => other,
            };
            let mut session = connected.unwrap_or_else(|e| panic!("connect {name}: {e}"));
            let events = session.take_events().expect("events");
            sessions.push((name, session, events));
        }
        let until = Instant::now() + Duration::from_secs(150);
        let ikev1 = tokio::spawn(client_rekeys("l2tp-ike1", 60, 90, until));
        sleep(Duration::from_secs(3)).await;
        let first = spis();
        assert!(first.len() >= 6, "three SA pairs: {}", first.len());
        let mut tasks = tokio::task::JoinSet::new();
        for (name, session, mut events) in sessions {
            tasks.spawn(async move {
                let (rounds, lost) = steady(&session, name, until).await;
                println!("{name}: {rounds} rounds, {lost} datagrams lost");
                assert_eq!(session.state(), SessionState::Connected);
                assert!(lost <= 3, "{name} lost {lost} datagrams of {rounds}");
                while let Ok(event) = events.try_recv() {
                    assert!(
                        !matches!(
                            event,
                            SessionEvent::StateChanged(SessionState::Reconnecting { .. })
                        ),
                        "{name} reconnected"
                    );
                }
                session
            });
        }
        sleep(until.saturating_duration_since(Instant::now()) - Duration::from_secs(5)).await;
        let now = spis();
        assert!(now.len() >= 6, "three SA pairs: {}", now.len());
        assert!(
            !now.iter().any(|spi| first.contains(spi)),
            "an ESP SA was never replaced"
        );
        let sessions = tasks.join_all().await;
        ikev1.await.expect("IKEv1 session");
        for session in sessions {
            session.disconnect().await.expect("disconnect");
        }
    }

    /// The client replaces its own IKEv2 SAs, the IKE SA included, under traffic. RouterOS
    /// lets an IKE SA outlive its lifetime, so only the client ever starts this.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab"]
    async fn our_own_ikev2_rekeys_do_not_disturb_traffic() {
        tracing();
        let ike_spis = || {
            let list = lab(
                "vpn-lab",
                ":foreach i in=[/ip ipsec active-peers find] do={:put [/ip ipsec active-peers get $i spii]}",
            );
            list.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let until = Instant::now() + Duration::from_secs(65);
        let tasks = ["ipsec-split", "l2tp-ike2"]
            .map(|name| tokio::spawn(client_rekeys(name, 20, 45, until)));
        sleep(Duration::from_secs(5)).await;
        let first = (spis(), ike_spis());
        assert!(first.0.len() >= 4 && first.1.len() >= 2, "{first:?}");
        sleep(until.saturating_duration_since(Instant::now()) - Duration::from_secs(5)).await;
        let now = (spis(), ike_spis());
        assert!(now.0.len() >= 4 && now.1.len() >= 2, "{now:?}");
        assert!(
            !now.0.iter().any(|spi| first.0.contains(spi)),
            "an ESP SA was never replaced"
        );
        assert!(
            !now.1.iter().any(|spi| first.1.contains(spi)),
            "an IKE SA was never replaced"
        );
        for task in tasks {
            task.await.expect("session");
        }
    }

    /// One WAN cut for every rebinding session at once.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn every_session_survives_the_same_wan_outage() {
        tracing();
        let mut sessions = Vec::new();
        for name in PROFILES {
            let session = VpnClient::new()
                .connect_rebinding(config(name), ConnectOptions::default())
                .await
                .unwrap_or_else(|e| panic!("connect {name}: {e}"));
            assert_lan_traffic(&session, name).await;
            sessions.push((name, session));
        }
        lab("vpn-lab", "/interface disable pppoe-wan");
        sleep(Duration::from_secs(20)).await;
        lab("vpn-lab", "/interface enable pppoe-wan");
        let back = Instant::now();
        let mut tasks = tokio::task::JoinSet::new();
        for (name, session) in sessions {
            tasks.spawn(async move {
                while timeout(Duration::from_secs(3), tcp_echo(&session, b"after\n"))
                    .await
                    .map_or(true, |r| r.is_err())
                {
                    assert!(
                        back.elapsed() < Duration::from_secs(180),
                        "{name}: no traffic; state {:?}",
                        session.state()
                    );
                    sleep(Duration::from_secs(1)).await;
                }
                println!(
                    "{name}: traffic {:?} after the link returned",
                    back.elapsed()
                );
                assert_lan_traffic(&session, name).await;
                session.disconnect().await.expect("disconnect");
            });
        }
        tasks.join_all().await;
    }

    /// A session that retries for as long as an outage in these tests lasts.
    async fn patient(name: &str) -> (Session, tokio::sync::mpsc::Receiver<SessionEvent>) {
        let mut config = config(name);
        match &mut config {
            ConnectConfig::Ipsec(ipsec) => ipsec.dpd_interval = Duration::from_secs(10),
            ConnectConfig::L2tp(l2tp) => l2tp.ipsec.dpd_interval = Duration::from_secs(10),
            _ => {}
        }
        let mut options = one_attempt(Duration::from_secs(15));
        options.session.reconnect.max_attempts = 40;
        patient_with(name, config, options).await
    }

    async fn patient_with(
        name: &str,
        config: ConnectConfig,
        options: ConnectOptions,
    ) -> (Session, tokio::sync::mpsc::Receiver<SessionEvent>) {
        let mut session = VpnClient::new()
            .connect_rebinding(config, options)
            .await
            .unwrap_or_else(|e| panic!("connect {name}: {e}"));
        let events = session.take_events().expect("events");
        (session, events)
    }

    /// Waits until TCP echoes return, at most `limit`; whether the session reconnected.
    async fn recovered(
        name: &str,
        session: &Session,
        events: &mut tokio::sync::mpsc::Receiver<SessionEvent>,
        limit: Duration,
    ) -> bool {
        let start = Instant::now();
        while timeout(Duration::from_secs(3), tcp_echo(session, b"after\n"))
            .await
            .map_or(true, |r| r.is_err())
        {
            if session.state() == SessionState::Failed || start.elapsed() > limit {
                let mut seen = Vec::new();
                while let Ok(event) = events.try_recv() {
                    seen.push(event);
                }
                panic!("{name}: no traffic; {seen:?}");
            }
            sleep(Duration::from_secs(1)).await;
        }
        assert_lan_traffic(session, name).await;
        let mut reconnected = false;
        while let Ok(event) = events.try_recv() {
            reconnected |= matches!(
                event,
                SessionEvent::StateChanged(SessionState::Reconnecting { .. })
            );
        }
        println!(
            "{name}: traffic after {:?}, reconnected: {reconnected}",
            start.elapsed()
        );
        reconnected
    }

    /// Makes the gateway forget every session.
    fn drop_every_session() {
        lab(
            "vpn-lab",
            "/ip ipsec active-peers kill-connections; /ppp active remove [find name~\"^vpnrs-\"]",
        );
    }

    /// The gateway forgets every session at once, as after a reboot; each reconnects.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; ends all its sessions"]
    async fn sessions_the_gateway_dropped_reconnect() {
        tracing();
        let mut sessions = Vec::new();
        for name in PROFILES.into_iter().filter(|name| *name != "wg-split") {
            sessions.push((name, patient(name).await));
        }
        drop_every_session();
        sleep(Duration::from_secs(1)).await;
        for (name, (session, mut events)) in sessions {
            let limit = Duration::from_secs(120);
            assert!(
                recovered(name, &session, &mut events, limit).await,
                "{name} never noticed"
            );
            session.disconnect().await.expect("disconnect");
        }
    }

    /// An outage longer than dead peer detection: the IPsec sessions give the gateway up
    /// and connect again once it answers.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; disrupts its WAN"]
    async fn dead_peer_detection_ends_in_a_reconnect() {
        tracing();
        let mut sessions = Vec::new();
        for name in ["ipsec-split", "l2tp-ike2", "l2tp-ike1"] {
            sessions.push((name, patient(name).await));
        }
        lab("vpn-lab", "/interface disable pppoe-wan");
        sleep(Duration::from_secs(55)).await;
        lab("vpn-lab", "/interface enable pppoe-wan");
        for (name, (session, mut events)) in sessions {
            let limit = Duration::from_secs(120);
            assert!(
                recovered(name, &session, &mut events, limit).await,
                "{name} never noticed"
            );
            session.disconnect().await.expect("disconnect");
        }
    }

    /// Random loss between the client and the gateway, removed when dropped.
    struct Loss;

    impl Loss {
        const RULE: &str = "/ip firewall filter remove [find comment=\"vpnrs: loss\"]";

        fn percent(percent: u8) -> Self {
            lab("ips-lab", Self::RULE);
            for side in ["src", "dst"] {
                lab(
                    "ips-lab",
                    &format!(
                        "/ip firewall filter add chain=forward action=drop random={percent} \
                         {side}-address=100.64.50.10 comment=\"vpnrs: loss\" \
                         place-before=[:pick [find chain=forward] 0]"
                    ),
                );
            }
            Self
        }

        fn dropped() -> u32 {
            let counts = lab(
                "ips-lab",
                ":foreach i in=[/ip firewall filter find comment=\"vpnrs: loss\"] \
                 do={:put [/ip firewall filter get $i packets]}",
            );
            counts
                .split_whitespace()
                .map(|n| n.parse::<u32>().unwrap())
                .sum()
        }
    }

    impl Drop for Loss {
        fn drop(&mut self) {
            lab("ips-lab", Self::RULE);
        }
    }

    /// One packet in twenty is lost each way, while connecting and afterwards: every
    /// handshake and every byte of TCP still completes, without a reconnect.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; makes its uplink lossy for a while"]
    async fn packet_loss_delays_but_breaks_nothing() {
        tracing();
        let _loss = Loss::percent(5);
        let mut tasks = tokio::task::JoinSet::new();
        for name in PROFILES {
            tasks.spawn(async move {
                let mut session = VpnClient::new()
                    .connect(config(name), ConnectOptions::default())
                    .await
                    .unwrap_or_else(|e| panic!("connect {name}: {e}"));
                let mut events = session.take_events().expect("events");
                let bulk: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
                let mut lost = 0;
                for round in 0..10 {
                    tcp_echo(&session, &bulk)
                        .await
                        .unwrap_or_else(|e| panic!("{name} round {round}: tcp: {e}"));
                    lost += udp_echo_within(&session, b"loss", 8)
                        .await
                        .unwrap_or_else(|e| panic!("{name} round {round}: udp: {e}"));
                }
                println!("{name}: 10 rounds of 32 KiB, {lost} datagrams lost");
                assert_eq!(session.state(), SessionState::Connected);
                while let Ok(event) = events.try_recv() {
                    assert!(
                        !matches!(
                            event,
                            SessionEvent::StateChanged(SessionState::Reconnecting { .. })
                        ),
                        "{name} reconnected"
                    );
                }
                session.disconnect().await.expect("disconnect");
            });
        }
        tasks.join_all().await;
        let dropped = Loss::dropped();
        println!("the lossy hop dropped {dropped} packets");
        assert!(dropped > 0, "nothing was lost");
    }

    /// Protocols whose gateway assigns the client's address.
    const LEASED: [&str; 5] = [
        "ovpn-split",
        "ipsec-split",
        "sstp-split",
        "l2tp-ike2",
        "l2tp-ike1",
    ];

    /// The gateway leases addresses from another part of its pools, to every user, and
    /// names a second DNS server. Put back when dropped.
    struct MovedPools;

    impl MovedPools {
        fn set() -> Self {
            let guard = Self;
            Self::apply(100, 120, "172.30.50.10,172.30.50.1");
            lab(
                "vpn-lab",
                "/ppp secret unset [find comment=\"vpnrs: l2tp\"] remote-address",
            );
            guard
        }

        fn apply(first: u8, last: u8, dns: &str) {
            let pools = [
                ("vpnrs-ovpn", 20),
                ("vpnrs-ike2", 30),
                ("vpnrs-sstp", 40),
                ("vpnrs-l2tp", 50),
            ]
            .map(|(name, net)| {
                format!(
                    "/ip pool set [find name={name}] \
                     ranges=10.77.{net}.{first}-10.77.{net}.{last}; "
                )
            })
            .concat();
            lab(
                "vpn-lab",
                &format!(
                    "{pools}/ppp profile set [find name~\"^vpnrs-\"] dns-server={dns}; \
                     /ip ipsec mode-config set [find name=vpnrs-ike2] static-dns={dns}"
                ),
            );
        }
    }

    impl Drop for MovedPools {
        fn drop(&mut self) {
            Self::apply(10, 99, "172.30.50.10");
            lab(
                "vpn-lab",
                "/ppp secret set [find name=vpnrs-l2tp] remote-address=10.77.50.2; \
                 /ppp secret set [find name=vpnrs-l2tp-ike1] remote-address=10.77.50.3",
            );
        }
    }

    /// As [`patient`], and willing to take another address.
    async fn accepting(
        name: &str,
        max_attempts: u32,
    ) -> (Session, tokio::sync::mpsc::Receiver<SessionEvent>) {
        let mut options = one_attempt(Duration::from_secs(15));
        options.session.reconnect.max_attempts = max_attempts;
        options.session.accept_new_tunnel_config = true;
        patient_with(name, config(name), options).await
    }

    /// The addresses the gateway has given to live clients.
    fn leases() -> String {
        lab(
            "vpn-lab",
            ":foreach i in=[/ppp active find name~\"^vpnrs-\"] do={:put [/ppp active get $i address]}; \
             :foreach i in=[/ip ipsec active-peers find dynamic-address!=\"\"] \
             do={:put [/ip ipsec active-peers get $i dynamic-address]}",
        )
    }

    /// The pools move while the sessions are up, then the gateway drops them: each comes
    /// back with an address of the new range, tells the application both configurations,
    /// carries traffic from the new address only and leaves the host alone.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; ends all its sessions and moves its address pools"]
    async fn accepted_new_addresses_from_a_pool_carry_traffic() {
        tracing();
        let host = host_snapshot();
        let mut sessions = Vec::new();
        for name in LEASED {
            let (session, events) = accepting(name, 40).await;
            assert_lan_traffic(&session, name).await;
            let old = session.current_tunnel_config();
            let socket = session
                .udp_bind(SocketAddr::new(old.addresses[0].addr(), 0))
                .unwrap();
            sessions.push((name, session, events, old, socket));
        }
        let _pools = MovedPools::set();
        drop_every_session();
        for (name, session, mut events, old, socket) in sessions {
            let start = Instant::now();
            // Changing its mode-config already makes the gateway drop the IKEv2 sessions once,
            // so one may move twice; each event starts where the last one ended.
            let mut current = old.clone();
            while current == old || session.current_tunnel_config() != current {
                let event = timeout(Duration::from_secs(120), events.recv())
                    .await
                    .unwrap_or_else(|_| panic!("{name}: no new address; {:?}", session.state()))
                    .expect("events");
                if let SessionEvent::TunnelConfigChanged {
                    previous,
                    current: next,
                } = event
                {
                    println!(
                        "{name}: {} -> {}, dns {:?} -> {:?}, after {:?}",
                        previous.addresses[0],
                        next.addresses[0],
                        previous.dns,
                        next.dns,
                        start.elapsed()
                    );
                    assert_eq!(previous, current, "{name}");
                    current = next;
                }
            }
            assert_eq!(*session.tunnel_config(), *old, "{name}");
            let new_ip = current.addresses[0].addr();
            let IpAddr::V4(v4) = new_ip else {
                panic!("{name}: {new_ip}")
            };
            assert!(
                v4.octets()[3] >= 100,
                "{name}: {new_ip} is not of the moved pool"
            );
            assert_ne!(current.dns, old.dns, "{name}");

            let mut state = session.watch_state();
            timeout(
                Duration::from_secs(5),
                state.wait_for(|s| *s == SessionState::Connected),
            )
            .await
            .expect("connected")
            .unwrap();
            assert_eq!(session.current_tunnel_config(), current, "{name}");
            let target = SocketAddr::new(TARGET.into(), 7);
            assert!(socket.send_to(b"stale", target).await.is_err(), "{name}");
            let old_ip = old.addresses[0].addr();
            assert!(session.udp_bind(SocketAddr::new(old_ip, 0)).is_err());
            assert_lan_traffic(&session, name).await;
            // The target sees the new address.
            assert_dns_through_tunnel(&session).await;
            let leases = leases();
            assert!(leases.contains(&new_ip.to_string()), "{name}: {leases}");
            assert!(
                !leases.lines().any(|l| l.trim() == old_ip.to_string()),
                "{name}: the gateway still holds {old_ip}: {leases}"
            );
            session.disconnect().await.expect("disconnect");
        }
        assert_eq!(host, host_snapshot(), "the host changed");
    }

    /// Without the option, the same move ends every session with the reason, and nothing
    /// of the refused tunnel is used or left open at the gateway.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; ends all its sessions and moves its address pools"]
    async fn new_addresses_are_refused_by_default() {
        tracing();
        let mut sessions = Vec::new();
        for name in LEASED {
            sessions.push((name, patient(name).await));
        }
        let _pools = MovedPools::set();
        drop_every_session();
        for (name, (session, mut events)) in sessions {
            let mut state = session.watch_state();
            timeout(
                Duration::from_secs(120),
                state.wait_for(|s| *s == SessionState::Failed),
            )
            .await
            .unwrap_or_else(|_| panic!("{name} did not end"))
            .unwrap();
            // The reason follows the state.
            sleep(Duration::from_millis(100)).await;
            let mut refused = false;
            while let Ok(event) = events.try_recv() {
                assert!(!matches!(event, SessionEvent::TunnelConfigChanged { .. }));
                refused |= matches!(&event, SessionEvent::Warning(w) if w.contains("configuration changed"));
            }
            assert!(refused, "{name} failed for another reason");
            assert_eq!(*session.current_tunnel_config(), *session.tunnel_config());
            assert!(tcp_echo(&session, b"refused\n").await.is_err());
            session.disconnect().await.expect("disconnect");
        }
        let start = Instant::now();
        while !leases().trim().is_empty() {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "left at the gateway: {}",
                leases()
            );
            sleep(Duration::from_secs(2)).await;
        }
    }

    /// Users with a fixed address reconnect silently even when the option is on, and a
    /// reconnect the gateway refuses ends the session with nothing published.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the RouterOS lab; ends all its sessions and disables its L2TP users"]
    async fn an_unchanged_address_is_silent_and_a_refused_reconnect_publishes_nothing() {
        struct DisabledUsers;
        impl DisabledUsers {
            fn set(disabled: &str) {
                lab(
                    "vpn-lab",
                    &format!("/ppp secret set [find comment=\"vpnrs: l2tp\"] disabled={disabled}"),
                );
            }
        }
        impl Drop for DisabledUsers {
            fn drop(&mut self) {
                Self::set("no");
            }
        }

        tracing();
        let mut sessions = Vec::new();
        for name in ["l2tp-ike2", "l2tp-ike1"] {
            sessions.push((name, accepting(name, 5).await));
        }
        drop_every_session();
        let is_change = |e: &SessionEvent| matches!(e, SessionEvent::TunnelConfigChanged { .. });
        for (name, (session, events)) in &mut sessions {
            let connected = async {
                let mut lost = false;
                while let Some(event) = events.recv().await {
                    assert!(!is_change(&event), "{name}: {event:?}");
                    match event {
                        SessionEvent::StateChanged(SessionState::Reconnecting { .. }) => {
                            lost = true;
                        }
                        SessionEvent::StateChanged(SessionState::Connected) if lost => break,
                        _ => {}
                    }
                }
            };
            timeout(Duration::from_secs(120), connected)
                .await
                .unwrap_or_else(|_| panic!("{name} did not reconnect"));
            assert_lan_traffic(session, name).await;
            assert_eq!(*session.current_tunnel_config(), *session.tunnel_config());
        }

        let _users = DisabledUsers;
        DisabledUsers::set("yes");
        drop_every_session();
        for (name, (session, mut events)) in sessions {
            let mut state = session.watch_state();
            timeout(
                Duration::from_secs(120),
                state.wait_for(|s| *s == SessionState::Failed),
            )
            .await
            .unwrap_or_else(|_| panic!("{name} did not end"))
            .unwrap();
            while let Ok(event) = events.try_recv() {
                assert!(!is_change(&event), "{name}: {event:?}");
            }
            assert_eq!(*session.current_tunnel_config(), *session.tunnel_config());
            assert!(tcp_echo(&session, b"refused\n").await.is_err());
            session.disconnect().await.expect("disconnect");
        }
    }
}
