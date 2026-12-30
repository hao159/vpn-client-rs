//! Live steps against the lab's strongSwan gateway, run by `scripts/interop/run-m3.sh`
//! cases smoke, retry, data, child-rekey, ike-rekey, rekey-pfs, client-rekey and
//! client-rekey-pfs. Ignored by default; they read the `VPNRS_IPSEC_*` variables the
//! fixture exports (`VPNRS_IPSEC_PASSWORD_FILE` is a path, and the password itself is
//! never printed). The client rekey steps need the `testing` feature for
//! `IpsecEngine::with_test_lifetimes`.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::time::Instant;

use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use vpn_core::{EngineContext, SessionEvent, VpnEngine};
use vpn_ipsec::live::{HandshakeReport, handshake_then_delete};
use vpn_ipsec::{DEFAULT_DPD_INTERVAL, DEFAULT_MTU, EapPassword, IpsecConfig, IpsecEngine};

/// ECP_384, the group the retry variant's gateway insists on.
const ECP_384: u16 = 20;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

fn config() -> IpsecConfig {
    let mut config = IpsecConfig::default();
    config.gateway = env("VPNRS_IPSEC_GATEWAY");
    config.ca_pem = read(&env("VPNRS_IPSEC_CA"));
    config.gateway_id = env("VPNRS_IPSEC_GATEWAY_ID");
    config.eap_identity = env("VPNRS_IPSEC_EAP_ID");
    config.eap_password = Some(EapPassword::new(
        read(&env("VPNRS_IPSEC_PASSWORD_FILE"))
            .trim_end()
            .to_owned(),
    ));
    config.mtu = DEFAULT_MTU;
    config.dpd_interval = DEFAULT_DPD_INTERVAL;
    config
}

fn expected_address() -> Ipv4Addr {
    let cidr = env("VPNRS_IPSEC_EXPECTED_ADDR");
    cidr.split('/')
        .next()
        .unwrap()
        .parse()
        .expect("VPNRS_IPSEC_EXPECTED_ADDR is a.b.c.d/32")
}

async fn handshake() -> HandshakeReport {
    let report = handshake_then_delete(&config(), Duration::from_secs(15))
        .await
        .unwrap_or_else(|e| panic!("handshake with the lab gateway failed: {e}"));
    println!(
        "handshake {} ms: address {}, dns {:?}, attempts {}, cookies {}, ke retry group {:?}",
        report.elapsed.as_millis(),
        report.address,
        report.dns,
        report.attempts,
        report.cookies,
        report.ke_retry_group,
    );
    assert_eq!(report.address, expected_address());
    assert!(report.elapsed < Duration::from_secs(14));
    report
}

/// Checks the connect events: the gateway the engine resolved, then the handshake.
/// Returns the gateway the engine reported.
async fn expect_handshake(events: &mut tokio::sync::mpsc::Receiver<SessionEvent>) -> SocketAddr {
    let gateway = env("VPNRS_IPSEC_GATEWAY");
    let remote = match events.recv().await {
        Some(SessionEvent::RemoteSelected { remote }) => {
            assert_eq!(remote.to_string(), gateway, "the configured gateway");
            remote
        }
        other => panic!("expected RemoteSelected first, got {other:?}"),
    };
    assert_eq!(events.recv().await, Some(SessionEvent::HandshakeCompleted));
    remote
}

/// Records a leak-audit marker for `scripts/leak/audit.sh --live`, which traces the test
/// with strace and judges only what happens between `session-begin` and `session-end`;
/// `endpoint/<ip:port>` names the only outside destination allowed. The open fails
/// harmlessly; strace records its path.
fn audit(marker: &str) {
    eprintln!("AUDIT {marker}");
    let _ = std::fs::File::open(format!("/vpnrs-audit/{marker}"));
}

/// Establishes an IKE SA with EAP-MSCHAPv2, checks the assigned address, then deletes it.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh smoke)"]
async fn live_ipsec_handshake() {
    let report = handshake().await;
    assert_eq!(report.attempts, 1);
}

/// Against the retry variant: echoes a COOKIE and moves to ECP_384 on INVALID_KE_PAYLOAD.
#[tokio::test]
#[ignore = "needs the lab strongSwan retry gateway (scripts/interop/run-m3.sh retry)"]
async fn live_ipsec_retry() {
    let report = handshake().await;
    assert!(report.cookies >= 1, "no COOKIE was demanded");
    assert_eq!(report.ke_retry_group, Some(ECP_384));
}

/// The gateway's inner address (`10.209.0.1` on its loopback).
const GATEWAY_INNER: Ipv4Addr = Ipv4Addr::new(10, 209, 0, 1);

/// RFC 1071 Internet checksum.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP echo request from `src` to `dst`.
fn echo_request(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = u16::try_from(20 + icmp.len()).unwrap();
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0x12, 0x34, 0, 0, 64, 1, 0, 0]);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

/// Connects through the engine, then one ICMP echo request to the gateway's inner address
/// gets its reply through ESP.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh data)"]
async fn live_ipsec_data() {
    let engine = IpsecEngine::new(config()).expect("valid config");
    let cancel = CancellationToken::new();
    let (events, mut events_rx) = tokio::sync::mpsc::channel(64);
    let started = Instant::now();
    let mut tunnel = engine
        .connect(EngineContext {
            cancel: cancel.clone(),
            legacy: vpn_core::LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 64,
            deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
            prompter: None,
        })
        .await
        .expect("connect to the lab gateway");
    println!(
        "established in {} ms: config {:?}",
        started.elapsed().as_millis(),
        tunnel.config
    );
    expect_handshake(&mut events_rx).await;
    let local = expected_address();
    let marker = env("VPNRS_IPSEC_MARKER");
    let (id, mut reply) = (0x7a7a, None);
    for seq in 1..=3u16 {
        let sent = Instant::now();
        let request = echo_request(local, GATEWAY_INNER, id, seq, marker.as_bytes());
        tunnel
            .packets
            .tx
            .send(Bytes::from(request))
            .await
            .expect("tunnel accepts the packet");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while let Ok(Some(p)) = tokio::time::timeout_at(deadline, tunnel.packets.rx.recv()).await {
            let is_reply = p.len() >= 28
                && p[9] == 1
                && p[12..16] == GATEWAY_INNER.octets()
                && p[16..20] == local.octets()
                && p[20] == 0
                && p[24..26] == id.to_be_bytes()
                && p[26..28] == seq.to_be_bytes();
            if is_reply {
                assert_eq!(&p[28..], marker.as_bytes(), "echo payload");
                reply = Some((seq, sent.elapsed()));
                break;
            }
        }
        if reply.is_some() {
            break;
        }
    }
    let (seq, rtt) = reply.expect("no ICMP echo reply through the tunnel");
    println!(
        "icmp echo reply from {GATEWAY_INNER} (seq {seq}) in {} ms",
        rtt.as_millis()
    );
    cancel.cancel();
    tunnel
        .driver
        .await
        .expect("driver task")
        .expect("driver stopped cleanly");
    // The DELETE on exit is fire-and-forget; give the gateway a moment before the runner
    // checks that no SA is left.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// The engine's debug log, kept in memory so a test can count what its driver did.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    /// Captures `vpn_ipsec` debug events on this thread, which runs the whole
    /// current-thread test runtime, until the guard drops.
    fn install() -> (Self, tracing::subscriber::DefaultGuard) {
        let capture = Self::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter("vpn_ipsec=debug")
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (capture, tracing::subscriber::set_default(subscriber))
    }

    /// Lines of the log that hold `message`.
    fn count(&self, message: &str) -> usize {
        let log = self.0.lock().expect("log buffer");
        String::from_utf8_lossy(&log)
            .lines()
            .filter(|l| l.contains(message))
            .count()
    }

    /// Prints the log, for the run's evidence.
    fn print(&self) {
        let log = self.0.lock().expect("log buffer");
        println!(
            "--- engine log ---\n{}--- end ---",
            String::from_utf8_lossy(&log)
        );
    }
}

/// What an echo stream through the tunnel saw.
#[derive(Debug)]
struct Soak {
    sent: u32,
    replies: u32,
    /// Longest time without a reply, including the stretch before the first one and
    /// after the last one.
    max_gap: Duration,
}

/// Echo requests go out every 500 ms; a longer stretch than this without a reply fails
/// the soak. Rekeys are make-before-break and should cause no gap at all; the slack
/// covers the lab's known return-path loss.
const MAX_GAP: Duration = Duration::from_secs(3);

impl Soak {
    fn check(&self) {
        println!(
            "echo soak: {} requests, {} replies, longest gap {} ms",
            self.sent,
            self.replies,
            self.max_gap.as_millis()
        );
        assert!(
            self.max_gap <= MAX_GAP,
            "no echo reply for {} ms",
            self.max_gap.as_millis()
        );
        assert!(
            u64::from(self.replies) * 10 >= u64::from(self.sent) * 9,
            "fewer than 90 % of the echo requests were answered"
        );
    }
}

/// Connects through `engine` and sends an ICMP echo request to the gateway's inner
/// address every 500 ms for `length`, counting replies. Fails if the tunnel ends early;
/// at the end, cancels it and checks that its driver stops cleanly. The whole soak, with
/// every rekey in it, is one leak-audit window whose endpoint is the gateway the engine
/// reports (`run-m3.sh --leak-audit ike-rekey`).
async fn soak(engine: IpsecEngine, length: Duration) -> Soak {
    let cancel = CancellationToken::new();
    let (events, mut events_rx) = tokio::sync::mpsc::channel(64);
    audit("session-begin");
    let mut tunnel = engine
        .connect(EngineContext {
            cancel: cancel.clone(),
            legacy: vpn_core::LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 64,
            deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
            prompter: None,
        })
        .await
        .expect("connect to the lab gateway");
    let remote = expect_handshake(&mut events_rx).await;
    audit(&format!("endpoint/{remote}"));
    let local = expected_address();
    let marker = env("VPNRS_IPSEC_MARKER");
    let id = 0x7b7b;
    let started = tokio::time::Instant::now();
    let end = started + length;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut result = Soak {
        sent: 0,
        replies: 0,
        max_gap: Duration::ZERO,
    };
    let mut last_reply = started;
    let mut seq = 0u16;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(end) => break,
            _ = tick.tick() => {
                seq = seq.wrapping_add(1);
                let request = echo_request(local, GATEWAY_INNER, id, seq, marker.as_bytes());
                tunnel
                    .packets
                    .tx
                    .send(Bytes::from(request))
                    .await
                    .expect("tunnel accepts the packet");
                result.sent += 1;
            }
            p = tunnel.packets.rx.recv() => {
                let Some(p) = p else {
                    let why = (&mut tunnel.driver).await;
                    panic!(
                        "the tunnel ended {} s into the soak: {why:?}",
                        started.elapsed().as_secs()
                    );
                };
                let is_reply = p.len() >= 28
                    && p[9] == 1
                    && p[12..16] == GATEWAY_INNER.octets()
                    && p[16..20] == local.octets()
                    && p[20] == 0
                    && p[24..26] == id.to_be_bytes()
                    && &p[28..] == marker.as_bytes();
                if is_reply {
                    let now = tokio::time::Instant::now();
                    result.max_gap = result.max_gap.max(now - last_reply);
                    last_reply = now;
                    result.replies += 1;
                }
            }
            r = &mut tunnel.driver => panic!(
                "the tunnel ended {} s into the soak: {r:?}",
                started.elapsed().as_secs()
            ),
        }
    }
    result.max_gap = result.max_gap.max(end - last_reply);
    cancel.cancel();
    tunnel
        .driver
        .await
        .expect("driver task")
        .expect("driver stopped cleanly");
    // The DELETE on exit is fire-and-forget; give the gateway a moment before the runner
    // checks that no SA is left.
    tokio::time::sleep(Duration::from_millis(500)).await;
    audit("session-end");
    result
}

/// Counts the driver log lines that hold `message`, and prints the count.
fn logged(log: &Capture, message: &str) -> usize {
    let n = log.count(message);
    println!("driver: {n} x '{message}'");
    n
}

/// Against `rw-rekey`, whose gateway rekeys the CHILD SA every 30 s: an echo stream runs
/// across at least two of those rekeys without a gap.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh child-rekey)"]
async fn live_child_rekey() {
    let (log, _guard) = Capture::install();
    let engine = IpsecEngine::new(config()).expect("valid config");
    let result = soak(engine, Duration::from_secs(75)).await;
    log.print();
    result.check();
    assert!(logged(&log, "gateway rekeyed the child SA") >= 2);
}

/// Against `rw-rekey`, whose gateway rekeys the IKE SA after 90 s: the echo stream runs
/// across the IKE SA rekey, which moves the CHILD SA, and the CHILD SA rekeys around it.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh ike-rekey)"]
async fn live_ike_rekey() {
    let (log, _guard) = Capture::install();
    let engine = IpsecEngine::new(config()).expect("valid config");
    let result = soak(engine, Duration::from_secs(105)).await;
    log.print();
    result.check();
    assert!(logged(&log, "gateway rekeyed the IKE SA") >= 1);
    assert!(logged(&log, "gateway rekeyed the child SA") >= 3);
}

/// Against `rw-rekey-pfs`, whose gateway rekeys the CHILD SA every 30 s with an ECP-256
/// key exchange; the runner checks the proposal in the gateway's log.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh rekey-pfs)"]
async fn live_rekey_pfs() {
    let (log, _guard) = Capture::install();
    let engine = IpsecEngine::new(config()).expect("valid config");
    let result = soak(engine, Duration::from_secs(75)).await;
    log.print();
    result.check();
    assert!(logged(&log, "gateway rekeyed the child SA") >= 2);
}

/// The client's CHILD SA lifetime in the client rekey steps, well inside the gateway's
/// 120 s CHILD SA life, so the gateway never expires an SA the client keeps.
#[cfg(feature = "testing")]
const CLIENT_CHILD_LIFETIME: Duration = Duration::from_secs(20);
/// The client's IKE SA lifetime in the client rekey steps.
#[cfg(feature = "testing")]
const CLIENT_IKE_LIFETIME: Duration = Duration::from_secs(45);

/// Connects with the short client lifetimes, runs the echo stream for 100 s and checks
/// that the client, never the gateway, rekeyed both SAs several times.
#[cfg(feature = "testing")]
async fn client_rekey_soak(log: &Capture) {
    let engine = IpsecEngine::new(config())
        .expect("valid config")
        .with_test_lifetimes(CLIENT_CHILD_LIFETIME, CLIENT_IKE_LIFETIME)
        .expect("valid test lifetimes");
    let result = soak(engine, Duration::from_secs(100)).await;
    log.print();
    result.check();
    assert!(logged(log, "child SA rekeyed") >= 3);
    assert!(logged(log, "IKE SA rekeyed") >= 2);
    assert_eq!(logged(log, "gateway rekeyed the"), 0);
    assert_eq!(logged(log, "rekey declined"), 0);
}

/// Against `rw-client-rekey`, whose gateway never rekeys: the client rekeys its CHILD SA
/// every 20 s and its IKE SA every 45 s, and the echo stream sees no gap.
#[cfg(feature = "testing")]
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh client-rekey)"]
async fn live_client_rekey() {
    let (log, _guard) = Capture::install();
    client_rekey_soak(&log).await;
    assert_eq!(logged(&log, "child SA rekey retried in another group"), 0);
}

/// Against `rw-client-rekey-pfs`, whose CHILD SA policy wants ECP-384 while the IKE SA
/// uses ECP-256: each client CHILD SA rekey draws INVALID_KE_PAYLOAD and is sent again
/// once, in ECP-384.
#[cfg(feature = "testing")]
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh client-rekey-pfs)"]
async fn live_client_rekey_pfs() {
    let (log, _guard) = Capture::install();
    client_rekey_soak(&log).await;
    assert!(logged(&log, "child SA rekey retried in another group") >= 3);
}
