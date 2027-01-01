//! Long run of many sessions against the Debian lab, for `scripts/interop/debian-lab/soak.py`,
//! which causes the faults and judges the output. Every line starting with `SOAK ` is one
//! JSON object with the seconds since the epoch in `t`.
//!
//! It runs stages of rising size (`VPNRS_SOAK_STAGES`, e.g. `13:7200,16:14400`), each with
//! new sessions. After each one it closes them and reports what is left.
#![allow(unsafe_code, reason = "a counting allocator cannot do without")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use tokio::time::{sleep, timeout};
use vpn_client::{
    ConnectConfig, ConnectOptions, RecoveryPolicy, Session, SessionEvent, SessionState, VpnClient,
};

#[path = "support/lab_traffic.rs"]
#[allow(dead_code, reason = "each lab uses its own part")]
mod lab_traffic;
use lab_traffic::{http_get, nonce, tcp_echo, udp_echo_once};

/// Counts the bytes in use. The resident size cannot tell a leak from memory that the
/// system's allocator keeps for later.
struct Counting;

static IN_USE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to the system's allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            IN_USE.fetch_add(layout.size(), Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) };
        IN_USE.fetch_sub(layout.size(), Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const PROFILES_ENV: &str = "VPNRS_DEBIAN_PROFILES";
const SSH_CONFIG_ENV: &str = "VPNRS_DEBIAN_SSH_CONFIG";
const TARGET: Ipv4Addr = Ipv4Addr::new(172, 30, 54, 10);
const TARGET6: Ipv6Addr = Ipv6Addr::new(0xfd54, 0x240, 0x54, 0, 0, 0, 0, 0x10);
const TARGET_NAME: &str = "target-eth2.vpnrs.test";
const TARGET_BODY: &str = "vpnrs-lab-target";

/// One client per login that allows only one.
const BASE: [&str; 13] = [
    "wg",
    "wg-psk",
    "ovpn-cert",
    "ovpn-rekey",
    "ovpn-tcp-rekey",
    "ovpn-tls12",
    "ike-mschapv2",
    "libreswan-psk",
    "l2tp-ike2",
    "softether-sstp",
    "softether-ovpn",
    "ovpn-dual",
    "ike-dual",
];
/// `lab.sh profiles` writes these with `-01` to `-10`.
const MORE: [&str; 4] = ["soak-wg", "soak-ovpn", "soak-ovpn-tcp", "soak-ike"];
/// Logins that allow any number of clients.
const SHARED: [&str; 2] = ["softether-sstp", "softether-ovpn"];

/// The profiles of the first `count` sessions.
fn profiles(count: usize) -> Vec<String> {
    let more = (1..=10).flat_map(|n| {
        let own = MORE.iter().map(move |kind| format!("{kind}-{n:02}"));
        own.chain(SHARED.map(str::to_owned))
    });
    let all = BASE.map(str::to_owned).into_iter().chain(more);
    all.take(count).collect()
}

fn say(kind: &str, fields: &str) {
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
    let comma = if fields.is_empty() { "" } else { "," };
    println!(
        "SOAK {{\"t\":{:.1},\"kind\":\"{kind}\"{comma}{fields}}}",
        now.as_secs_f64()
    );
}

/// `text` as a JSON string.
fn quoted(text: &str) -> String {
    let safe: String = text
        .chars()
        .map(|c| {
            if c.is_control() || c == '"' || c == '\\' {
                '\''
            } else {
                c
            }
        })
        .collect();
    format!("\"{safe}\"")
}

/// What this process holds, as JSON fields.
fn resources() -> (usize, usize, u64, String) {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let status = read("/proc/self/status");
    let field = |name: &str| -> u64 {
        let line = status.lines().find_map(|l| l.strip_prefix(name));
        line.and_then(|l| l.split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    };
    let links = std::fs::read_dir("/proc/self/fd")
        .expect("fd")
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok());
    let links: Vec<_> = links.map(|l| l.to_string_lossy().into_owned()).collect();
    let sockets = links.iter().filter(|l| l.starts_with("socket:")).count();
    let stat = read("/proc/self/stat");
    let ticks: u64 = stat
        .rsplit(')')
        .next()
        .map(|rest| rest.split_whitespace().skip(11).take(2))
        .map(|v| v.filter_map(|n| n.parse::<u64>().ok()).sum())
        .unwrap_or(0);
    let interfaces = std::fs::read_dir("/sys/class/net").map_or(0, Iterator::count);
    let routes =
        read("/proc/net/route").lines().count() + read("/proc/net/ipv6_route").lines().count();
    let tasks = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    let rss = field("VmRSS:");
    let text = format!(
        "\"rss_kib\":{rss},\"heap_kib\":{},\"cpu_s\":{:.2},\"threads\":{},\"fds\":{},\"sockets\":{sockets},\
         \"tasks\":{tasks},\"interfaces\":{interfaces},\"routes\":{routes}",
        IN_USE.load(Relaxed) / 1024,
        ticks as f64 / 100.0,
        field("Threads:"),
        links.len(),
    );
    (links.len(), tasks, rss, text)
}

#[derive(Default)]
struct Counts {
    tcp_ok: AtomicU64,
    tcp_failed: AtomicU64,
    udp: AtomicU64,
    udp_lost: AtomicU64,
    lost: AtomicU64,
    reconnected: AtomicU64,
    /// Only WireGuard reports the ones after the first.
    wg_handshakes: AtomicU64,
    up: AtomicBool,
}

fn options() -> ConnectOptions {
    let mut options = ConnectOptions::default();
    // A server that restarted may give another address.
    options.session.accept_new_tunnel_config = true;
    options
}

fn policy() -> RecoveryPolicy {
    let mut policy = RecoveryPolicy::default();
    policy.max_attempts = 30;
    policy.timeout = Some(Duration::from_secs(600));
    policy.after_server_close = true;
    policy
}

fn load(name: &str) -> ConnectConfig {
    lab_traffic::config(name)
}

/// Tells what happens to a session until it ends.
fn watch(session: &mut Session, label: String, counts: Arc<Counts>) {
    let mut events = session.take_events().expect("events");
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            let fields = |more: String| format!("\"session\":{}{more}", quoted(&label));
            match event {
                SessionEvent::HandshakeCompleted if label.contains("wg") => {
                    counts.wg_handshakes.fetch_add(1, Relaxed);
                }
                SessionEvent::TunnelLost { reason } => {
                    counts.up.store(false, Relaxed);
                    counts.lost.fetch_add(1, Relaxed);
                    say("lost", &fields(format!(",\"reason\":{}", quoted(&reason))));
                }
                SessionEvent::ReconnectAttemptFailed {
                    attempt, reason, ..
                } => say(
                    "attempt_failed",
                    &fields(format!(
                        ",\"attempt\":{attempt},\"reason\":{}",
                        quoted(&reason)
                    )),
                ),
                SessionEvent::Reconnected { attempts, downtime } => {
                    counts.up.store(true, Relaxed);
                    counts.reconnected.fetch_add(1, Relaxed);
                    say(
                        "reconnected",
                        &fields(format!(
                            ",\"attempts\":{attempts},\"downtime_s\":{:.2}",
                            downtime.as_secs_f64()
                        )),
                    );
                }
                SessionEvent::TunnelConfigChanged { .. } => {
                    say("new_address", &fields(String::new()))
                }
                SessionEvent::ReconnectStopped { cause, reason } => say(
                    "stopped",
                    &fields(format!(
                        ",\"cause\":\"{cause:?}\",\"reason\":{}",
                        quoted(&reason)
                    )),
                ),
                _ => {}
            }
        }
    });
}

/// One page over TCP through the IPv6 side of a tunnel.
async fn page6(session: &Session) -> Result<(), String> {
    let web = SocketAddr::new(TARGET6.into(), 80);
    let page = http_get(session, web, "[fd54:240:54::10]", "/").await?;
    if page.contains(TARGET_BODY) {
        Ok(())
    } else {
        Err("another page over IPv6".to_owned())
    }
}

/// Keeps one session with traffic until `stop`. A session that gave up is opened again.
async fn client(index: usize, profile: String, stop: Arc<AtomicBool>, counts: Arc<Counts>) {
    let label = format!("{index:02}-{profile}");
    let target = SocketAddr::new(IpAddr::V4(TARGET), 7);
    let dual = profile.ends_with("-dual");
    let name = quoted(&label);
    while !stop.load(Relaxed) {
        let started = Instant::now();
        let connected = VpnClient::new()
            .connect_with_recovery(load(&profile), options(), policy())
            .await;
        let mut session = match connected {
            Ok(session) => session,
            Err(e) => {
                let why = quoted(&e.to_string());
                say(
                    "connect_failed",
                    &format!("\"session\":{name},\"reason\":{why}"),
                );
                sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let took = started.elapsed().as_secs_f64();
        say(
            "connected",
            &format!("\"session\":{name},\"took_s\":{took:.2}"),
        );
        counts.up.store(true, Relaxed);
        watch(&mut session, label.clone(), Arc::clone(&counts));
        let mut round = 0u32;
        while !stop.load(Relaxed) && session.state() != SessionState::Failed {
            // Traffic is measured only while the tunnel is there.
            if session.state() == SessionState::Connected {
                round += 1;
                // Once a minute enough to cross a change of keys with a full window.
                let size = if round.is_multiple_of(12) {
                    256 * 1024
                } else {
                    512
                };
                let mut data = format!("{label} {} ", nonce()).into_bytes();
                data.resize(size, b'.');
                let at = counts.lost.load(Relaxed);
                let mut ok = tcp_echo(&session, &data).await;
                if dual && ok.is_ok() {
                    ok = page6(&session).await.map_err(|e| format!("IPv6: {e}"));
                }
                match ok {
                    Ok(()) => _ = counts.tcp_ok.fetch_add(1, Relaxed),
                    Err(e) => {
                        counts.tcp_failed.fetch_add(1, Relaxed);
                        let cut = counts.lost.load(Relaxed) != at
                            || session.state() != SessionState::Connected;
                        let why = quoted(&e);
                        say(
                            "tcp_failed",
                            &format!("\"session\":{name},\"tunnel_lost\":{cut},\"reason\":{why}"),
                        );
                    }
                }
                counts.udp.fetch_add(1, Relaxed);
                if !udp_echo_once(&session, target, &data[..64], Duration::from_secs(2)).await {
                    counts.udp_lost.fetch_add(1, Relaxed);
                }
                if dual {
                    counts.udp.fetch_add(1, Relaxed);
                    let echo = SocketAddr::new(TARGET6.into(), 7);
                    if !udp_echo_once(&session, echo, &data[..64], Duration::from_secs(2)).await {
                        counts.udp_lost.fetch_add(1, Relaxed);
                    }
                }
            }
            sleep(Duration::from_millis(4500 + (index as u64 * 37) % 1000)).await;
        }
        counts.up.store(false, Relaxed);
        if let Err(e) = session.disconnect().await {
            let why = quoted(&e.to_string());
            say(
                "disconnect_failed",
                &format!("\"session\":{name},\"reason\":{why}"),
            );
        }
    }
}

/// Runs `count` sessions for `lasting`, closes them and returns whether all ended in time.
async fn stage(count: usize, lasting: Duration) -> bool {
    let stop = Arc::new(AtomicBool::new(false));
    let mut clients = tokio::task::JoinSet::new();
    let mut all = Vec::new();
    for (index, profile) in profiles(count).into_iter().enumerate() {
        let counts = Arc::new(Counts::default());
        all.push((profile.clone(), Arc::clone(&counts)));
        clients.spawn(client(index, profile, Arc::clone(&stop), counts));
        sleep(Duration::from_millis(100)).await;
    }
    let started = Instant::now();
    let sample = Duration::from_secs(60).min(lasting / 3);
    while started.elapsed() < lasting {
        sleep(sample).await;
        let sum = |of: fn(&Counts) -> &AtomicU64| -> u64 {
            all.iter().map(|(_, c)| of(c).load(Relaxed)).sum()
        };
        let up = all.iter().filter(|(_, c)| c.up.load(Relaxed)).count();
        say(
            "sample",
            &format!(
                "\"sessions\":{count},\"up\":{up},\"tcp_ok\":{},\"tcp_failed\":{},\"udp\":{},\
                 \"udp_lost\":{},\"lost\":{},\"reconnected\":{},{}",
                sum(|c| &c.tcp_ok),
                sum(|c| &c.tcp_failed),
                sum(|c| &c.udp),
                sum(|c| &c.udp_lost),
                sum(|c| &c.lost),
                sum(|c| &c.reconnected),
                resources().3
            ),
        );
    }
    stop.store(true, Relaxed);
    let ended = timeout(Duration::from_secs(120), async {
        while let Some(done) = clients.join_next().await {
            done.expect("client");
        }
    })
    .await
    .is_ok();
    for (index, (profile, c)) in all.iter().enumerate() {
        say(
            "session_total",
            &format!(
                "\"session\":\"{index:02}-{profile}\",\"tcp_ok\":{},\"tcp_failed\":{},\"udp\":{},\
                 \"udp_lost\":{},\"lost\":{},\"reconnected\":{},\"wg_handshakes\":{}",
                c.tcp_ok.load(Relaxed),
                c.tcp_failed.load(Relaxed),
                c.udp.load(Relaxed),
                c.udp_lost.load(Relaxed),
                c.lost.load(Relaxed),
                c.reconnected.load(Relaxed),
                c.wg_handshakes.load(Relaxed)
            ),
        );
    }
    ended
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Debian lab; hours long, started by soak.py"]
async fn soak() {
    lab_traffic::tracing();
    let stages = std::env::var("VPNRS_SOAK_STAGES").expect("VPNRS_SOAK_STAGES");
    let stages: Vec<(usize, u64)> = stages
        .split(',')
        .map(|s| {
            let (count, secs) = s.split_once(':').expect("SESSIONS:SECONDS");
            (
                count.parse().expect("sessions"),
                secs.parse().expect("seconds"),
            )
        })
        .collect();
    // One short round loads caches and starts the threads of the runtime.
    assert!(stage(stages[0].0, Duration::from_secs(20)).await, "warm-up");
    sleep(Duration::from_secs(3)).await;
    let (files, tasks, _, text) = resources();
    say("baseline", &text);
    let mut clean = true;
    for (count, secs) in stages {
        say(
            "stage_begin",
            &format!("\"sessions\":{count},\"seconds\":{secs}"),
        );
        let ended = stage(count, Duration::from_secs(secs)).await;
        sleep(Duration::from_secs(3)).await;
        let (files_now, tasks_now, _, text) = resources();
        let ok = ended && files_now <= files && tasks_now <= tasks;
        clean &= ok;
        say(
            "stage_end",
            &format!("\"sessions\":{count},\"ended\":{ended},\"clean\":{ok},{text}"),
        );
    }
    assert!(clean, "something was left after a stage");
}
