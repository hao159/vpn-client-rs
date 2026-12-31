//! Traffic checks shared by the live lab tests. The test crate names its lab with
//! `PROFILES_ENV`, `SSH_CONFIG_ENV`, `TARGET`, `TARGET_NAME` and `TARGET_BODY`.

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

use super::{TARGET, TARGET_BODY, TARGET_NAME};

/// An Internet address outside every split-tunnel route.
pub const OUTSIDE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80);

pub fn profiles_dir() -> PathBuf {
    std::env::var_os(super::PROFILES_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("set {}; see scripts/interop", super::PROFILES_ENV))
}

pub fn config(name: &str) -> ConnectConfig {
    Profile::load(&profiles_dir(), name)
        .and_then(Profile::into_connect_config)
        .unwrap_or_else(|e| panic!("load profile {name}: {e}"))
}

/// One attempt with a short limit, for the checks that must fail.
pub fn one_attempt(limit: Duration) -> ConnectOptions {
    let mut options = ConnectOptions::default();
    options.session.connect_timeout = limit;
    options.session.reconnect =
        ReconnectPolicy::new(1, Duration::from_millis(100), Duration::from_millis(100));
    options
}

/// Engine logs on the test writer, filtered by `RUST_LOG` (default `warn`).
pub fn tracing() {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_test_writer()
        .try_init();
}

pub async fn connect(name: &str) -> Session {
    tracing();
    VpnClient::new()
        .connect(config(name), ConnectOptions::default())
        .await
        .unwrap_or_else(|e| panic!("connect {name}: {e}"))
}

/// The gateway of `profile` has no IPv6 and is asked for it: the session goes on with IPv4
/// and says so.
#[cfg(feature = "ipsec")]
pub async fn ipv6_request_is_narrowed(profile: &str) {
    let ConnectConfig::Ipsec(mut asking) = config(profile) else {
        panic!("{profile} is no IPsec profile")
    };
    asking.ipv6 = true;
    let mut session = VpnClient::new()
        .connect(ConnectConfig::Ipsec(asking), ConnectOptions::default())
        .await
        .unwrap_or_else(|e| panic!("{profile} with ipv6: {e}"));
    let mut events = session.take_events().expect("events");
    let mut warned = false;
    while let Ok(event) = events.try_recv() {
        warned |= matches!(event, SessionEvent::Warning(w) if w.contains("only IPv4"));
    }
    assert!(warned, "{profile}: no warning");
    assert_eq!(session.tunnel_config().addresses.len(), 1, "{profile}");
    assert_lan_traffic(&session, profile).await;
    session.disconnect().await.expect("disconnect");
}

/// Prints the session's warnings and state changes as they happen, for a failing test.
pub fn print_events(session: &mut Session) {
    let mut events = session.take_events().expect("events");
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            if matches!(
                event,
                SessionEvent::Warning(_) | SessionEvent::StateChanged(_)
            ) {
                println!("{event:?}");
            }
        }
    });
}

/// Runs a command on the lab host `host` of the OpenSSH config and returns stdout.
pub fn lab(host: &str, command: &str) -> String {
    let config = std::env::var(super::SSH_CONFIG_ENV)
        .unwrap_or_else(|_| panic!("set {} for this test", super::SSH_CONFIG_ENV));
    let out = ssh(&["-F", &config, "-o", "BatchMode=yes", host, command]);
    assert!(
        out.status.success(),
        "{host}: {command}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).replace('\r', "")
}

/// Runs ssh with `args` and collects its output. On Windows stderr is dropped.
pub fn ssh(args: &[&str]) -> std::process::Output {
    let mut ssh = Command::new("ssh");
    ssh.args(args);
    if !cfg!(windows) {
        return ssh.output().expect("run ssh");
    }
    // The ssh of Windows never ends when its stdout or stderr is a pipe, or when the
    // command writes about a kilobyte to a stderr that is a file.
    let file = std::env::temp_dir().join(format!("vpnrs-lab-{}", nonce()));
    ssh.stdout(std::fs::File::create(&file).expect("create output file"));
    ssh.stderr(std::process::Stdio::null());
    let mut output = ssh.output().expect("run ssh");
    output.stdout = std::fs::read(&file).expect("read output file");
    let _ = std::fs::remove_file(&file);
    output
}

/// The legacy mechanisms a session of `profile` reports, in order.
pub async fn legacy_warnings(profile: &str) -> Vec<LegacyMechanism> {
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

pub fn nonce() -> String {
    format!(
        "{:x}",
        std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_nanos()
    )
}

/// The host's routes, addresses, links and resolver configuration.
#[cfg(windows)]
pub fn host_snapshot() -> String {
    let script = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
        'routes'; Get-NetRoute | Sort-Object ifIndex, DestinationPrefix, NextHop |
            ForEach-Object { '{0} {1} {2} {3}' -f $_.ifIndex, $_.DestinationPrefix, $_.NextHop, $_.RouteMetric }
        'addresses'; Get-NetIPAddress | Sort-Object ifIndex, IPAddress |
            ForEach-Object { '{0} {1}/{2}' -f $_.ifIndex, $_.IPAddress, $_.PrefixLength }
        'links'; Get-NetAdapter -IncludeHidden | Sort-Object ifIndex |
            ForEach-Object { '{0} {1} {2}' -f $_.ifIndex, $_.Name, $_.Status }
        'dns'; Get-DnsClientServerAddress | Sort-Object InterfaceIndex, AddressFamily |
            ForEach-Object { '{0} {1}' -f $_.InterfaceIndex, ($_.ServerAddresses -join ',') }";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("run powershell");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success() && text.contains("dns"),
        "snapshot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    text
}

/// The host's routes, addresses, links and resolver configuration.
#[cfg(not(windows))]
pub fn host_snapshot() -> String {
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

pub async fn tcp_echo(session: &Session, payload: &[u8]) -> Result<(), String> {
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

pub async fn udp_echo(session: &Session, payload: &[u8]) -> Result<(), String> {
    // One lost datagram on a 1 Mbps CHR link is not a failure; three are.
    udp_echo_within(session, payload, 3).await.map(|_| ())
}

/// One UDP echo through `addr`; false when no reply came within `limit`.
pub async fn udp_echo_once(
    session: &Session,
    addr: SocketAddr,
    payload: &[u8],
    limit: Duration,
) -> bool {
    let any = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let Ok(socket) = session.udp_bind(any.parse().unwrap()) else {
        return false;
    };
    if socket.send_to(payload, addr).await.is_err() {
        return false;
    }
    let mut buf = vec![0u8; 2048];
    matches!(timeout(limit, socket.recv_from(&mut buf)).await,
        Ok(Ok((n, from))) if from == addr && &buf[..n] == payload)
}

/// Sends `payload` to the UDP echo service until it comes back intact, at most `tries`
/// times; the number of datagrams lost before that.
pub async fn udp_echo_within(session: &Session, payload: &[u8], tries: u32) -> Result<u32, String> {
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

pub async fn http_get(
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
pub async fn assert_lan_traffic(session: &Session, label: &str) {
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
        &TARGET.to_string(),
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
pub async fn assert_unrouted(session: &Session, addr: SocketAddr) {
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
pub async fn assert_mtu(session: &Session) {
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
pub async fn assert_dns_through_tunnel(session: &Session) {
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
pub async fn split_suite(profile: &str) {
    tunnel_suite(profile, false).await;
}

/// [`split_suite`], or the same for a tunnel that takes every IPv4 destination.
pub async fn tunnel_suite(profile: &str, full: bool) {
    let before = host_snapshot();
    let session = connect(profile).await;
    assert_lan_traffic(&session, profile).await;
    let default = "0.0.0.0/0".parse().unwrap();
    assert_eq!(session.tunnel_config().routes.contains(&default), full);
    if !full {
        assert_unrouted(&session, OUTSIDE).await;
    }
    assert_unrouted(&session, "[2606:4700:4700::1111]:80".parse().unwrap()).await;
    assert_mtu(&session).await;
    assert_dns_through_tunnel(&session).await;
    assert_eq!(before, host_snapshot(), "the host changed while connected");
    session.disconnect().await.expect("disconnect");
    assert_eq!(before, host_snapshot(), "the host changed after disconnect");
}

/// Each profile fails one short attempt; returns the errors for the caller to check.
pub async fn refused(profiles: &[&str]) -> Vec<String> {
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
pub async fn idle(profile: &str, secs: u64) {
    let session = connect(profile).await;
    assert_lan_traffic(&session, "idle-start").await;
    sleep(Duration::from_secs(secs)).await;
    assert_eq!(session.state(), SessionState::Connected);
    assert_lan_traffic(&session, "idle-end").await;
    session.disconnect().await.expect("disconnect");
}
