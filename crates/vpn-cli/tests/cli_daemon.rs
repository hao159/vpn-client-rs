//! `connect`, `status`, `disconnect` and `proxy` through the real binary, against
//! WireGuard profiles served by in-process `TestPeer`s.

mod support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use support::*;
use vpn_cli::daemon::transport;

/// The binary with a private runtime directory and a profiles directory.
fn cli(run: &Path, profiles: &Path) -> Command {
    let mut command = Command::new(exe());
    command
        .env(transport::RUNTIME_DIR_ENV, run)
        .arg("--profiles-dir")
        .arg(profiles);
    command
}

/// Runs a command off the async runtime: the test peer must keep running meanwhile.
async fn output(mut command: Command) -> Output {
    tokio::task::spawn_blocking(move || command.output().expect("run vpn-client"))
        .await
        .expect("join")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_exit(out: &Output, code: i32) {
    assert_eq!(
        out.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

/// Starts `vpn-client proxy` and waits for its `listening on` line.
async fn start_proxy(mut command: Command) -> (Child, SocketAddr) {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let listen = tokio::task::spawn_blocking(move || {
        let mut seen = Vec::new();
        while let Ok(line) = rx.recv_timeout(Duration::from_secs(20)) {
            if let Some(addr) = line.strip_prefix("listening on ") {
                return addr.parse::<SocketAddr>().expect("listen address");
            }
            seen.push(line);
        }
        panic!("proxy never listened: {seen:?}");
    })
    .await
    .expect("join");
    (child, listen)
}

/// Sends `payload` through the proxy and expects it echoed back.
async fn echo_through(listen: SocketAddr, payload: &'static [u8]) {
    tokio::task::spawn_blocking(move || {
        let mut tcp = TcpStream::connect(listen).expect("connect to proxy");
        tcp.set_read_timeout(Some(Duration::from_secs(20)))
            .expect("timeout");
        tcp.write_all(payload).expect("write");
        let mut echoed = vec![0u8; payload.len()];
        tcp.read_exact(&mut echoed).expect("echo");
        assert_eq!(echoed, payload);
    })
    .await
    .expect("join");
}

/// Whether a TCP connection to `addr` is still accepted.
fn listening(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

fn connect(run: &Path, profiles: &Path, name: &str) -> Command {
    let mut command = cli(run, profiles);
    command.args(["connect", "--profile", name]);
    command
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_twice_then_status_json_reports_one_session_in_the_schema() {
    let run = private_dir();
    let profiles = private_dir();
    let _peer = peer_profile(profiles.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());

    let first = output(connect(run.path(), profiles.path(), "corp")).await;
    assert_exit(&first, 0);
    let line = text(&first.stdout);
    assert!(line.starts_with("connected corp session-"), "{line}");
    let second = output(connect(run.path(), profiles.path(), "corp")).await;
    assert_exit(&second, 0);
    assert_eq!(text(&second.stdout), line, "a second session was made");

    let mut status = cli(run.path(), profiles.path());
    status.args(["status", "--json"]);
    let out = output(status).await;
    assert_exit(&out, 0);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("status JSON");
    assert_eq!(json["schema_version"], 1);
    let sessions = json["sessions"].as_array().expect("sessions");
    assert_eq!(sessions.len(), 1);
    let session = sessions[0].as_object().expect("session object");
    let mut keys: Vec<&str> = session.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "netstack_drops",
            "profile",
            "profiles_dir",
            "session_id",
            "state",
            "uptime_s"
        ]
    );
    assert_eq!(session["profile"], "corp");
    assert_eq!(session["state"], "connected");
    assert!(session["uptime_s"].is_u64());
    let drops = session["netstack_drops"].as_object().expect("drops");
    assert!(
        drops["inbound"].is_u64() && drops["outbound"].is_u64(),
        "{drops:?}"
    );
    assert_eq!(drops.len(), 2);

    let mut human = cli(run.path(), profiles.path());
    human.arg("status");
    let out = output(human).await;
    assert_exit(&out, 0);
    assert!(text(&out.stdout).starts_with("corp\tconnected\tsession-"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_profile_name_from_another_directory_is_refused() {
    let run = private_dir();
    let first = private_dir();
    let second = private_dir();
    let _a = peer_profile(first.path(), "corp").await;
    let _b = peer_profile(second.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());
    assert_exit(&output(connect(run.path(), first.path(), "corp")).await, 0);
    let out = output(connect(run.path(), second.path(), "corp")).await;
    assert_exit(&out, 2);
    assert!(text(&out.stderr).contains("already connected from"));
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_by_profile_all_and_stop() {
    let run = private_dir();
    let profiles = private_dir();
    let _a = peer_profile(profiles.path(), "a").await;
    let _b = peer_profile(profiles.path(), "b").await;
    let mut guard = DaemonGuard::new(run.path());
    for name in ["a", "b"] {
        assert_exit(&output(connect(run.path(), profiles.path(), name)).await, 0);
    }
    let pid = guard.record_pid().expect("daemon pid");

    let mut one = cli(run.path(), profiles.path());
    one.args(["disconnect", "--profile", "a"]);
    let out = output(one).await;
    assert_exit(&out, 0);
    assert_eq!(text(&out.stdout), "disconnected a\n");

    let mut again = cli(run.path(), profiles.path());
    again.args(["disconnect", "--profile", "a"]);
    let out = output(again).await;
    assert_exit(&out, 1);
    assert!(text(&out.stderr).contains("not connected: a"));

    assert_exit(&output(connect(run.path(), profiles.path(), "a")).await, 0);
    let mut all = cli(run.path(), profiles.path());
    all.args(["disconnect", "--all"]);
    let out = output(all).await;
    assert_exit(&out, 0);
    assert_eq!(text(&out.stdout), "disconnected a\ndisconnected b\n");
    assert!(
        process_alive(pid),
        "--all without --stop stopped the daemon"
    );

    let mut stop = cli(run.path(), profiles.path());
    stop.args(["disconnect", "--all", "--stop"]);
    assert_exit(&output(stop).await, 0);
    assert!(
        wait_for(Duration::from_secs(10), || !process_alive(pid)).await,
        "daemon still running after --stop"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn status_and_disconnect_never_start_a_daemon() {
    let run = private_dir();
    let profiles = private_dir();
    let mut status = cli(run.path(), profiles.path());
    status.arg("status");
    let out = output(status).await;
    assert_exit(&out, 0);
    assert_eq!(text(&out.stdout), "no sessions\n");

    let mut json = cli(run.path(), profiles.path());
    json.args(["status", "--json"]);
    let out = output(json).await;
    assert_exit(&out, 0);
    assert_eq!(
        text(&out.stdout),
        "{\"schema_version\":1,\"sessions\":[]}\n"
    );

    let mut disconnect = cli(run.path(), profiles.path());
    disconnect.args(["disconnect", "--profile", "corp"]);
    let out = output(disconnect).await;
    assert_exit(&out, 1);
    assert!(text(&out.stderr).contains("not connected: corp"));

    // No daemon left a lock, secret or pid file, so none started; on Windows the pipe
    // name derives from this directory, so no other daemon could have answered.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let entries: Vec<_> = std::fs::read_dir(run.path())
        .expect("read runtime dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert!(entries.is_empty(), "{entries:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_relays_through_the_daemon_until_the_proxy_process_dies() {
    let run = private_dir();
    let profiles = private_dir();
    let _peer = peer_profile(profiles.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());
    let mut command = cli(run.path(), profiles.path());
    command.args([
        "proxy",
        "--profile",
        "corp",
        "--listen",
        "127.0.0.1:0",
        "--remote",
        "10.99.0.1:7",
    ]);
    let (mut proxy, listen) = start_proxy(command).await;
    echo_through(listen, b"through the daemon").await;
    // The daemon holds the listener, not the proxy process.
    proxy.kill().expect("kill proxy");
    let _ = proxy.wait();
    assert!(
        wait_for(Duration::from_secs(10), || !listening(listen)).await,
        "the listener outlived the proxy process"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_foreground_relays_without_the_daemon() {
    let run = private_dir();
    let profiles = private_dir();
    let _peer = peer_profile(profiles.path(), "corp").await;
    let mut command = cli(run.path(), profiles.path());
    command.args([
        "proxy",
        "--foreground",
        "--profile",
        "corp",
        "--listen",
        "127.0.0.1:0",
        "--remote",
        "10.99.0.1:7",
    ]);
    let (mut proxy, listen) = start_proxy(command).await;
    echo_through(listen, b"in the foreground").await;
    assert!(
        daemon_pid(run.path()).is_none(),
        "a foreground proxy started the daemon"
    );
    proxy.kill().expect("kill proxy");
    let _ = proxy.wait();
}

#[tokio::test(flavor = "multi_thread")]
async fn one_profile_never_runs_in_the_daemon_and_a_foreground_proxy_at_once() {
    let run = private_dir();
    let profiles = private_dir();
    let elsewhere = private_dir();
    let _peer = peer_profile(profiles.path(), "corp").await;
    let _other = peer_profile(elsewhere.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());
    let foreground_from = |run: &Path, profiles: &Path| {
        let mut command = cli(run, profiles);
        command.args([
            "proxy",
            "--foreground",
            "--profile",
            "corp",
            "--listen",
            "127.0.0.1:0",
            "--remote",
            "10.99.0.1:7",
        ]);
        command
    };
    let foreground = |run: &Path| foreground_from(run, profiles.path());

    // The daemon holds the profile: a foreground proxy of the same name is refused,
    // from the same profiles directory or another one.
    assert_exit(
        &output(connect(run.path(), profiles.path(), "corp")).await,
        0,
    );
    for out in [
        output(foreground(run.path())).await,
        output(foreground_from(run.path(), elsewhere.path())).await,
    ] {
        assert_exit(&out, 1);
        assert!(
            text(&out.stderr).contains("is already in use"),
            "{}",
            text(&out.stderr)
        );
    }

    // A foreground proxy holds the profile: the daemon refuses to connect it.
    let mut disconnect = cli(run.path(), profiles.path());
    disconnect.args(["disconnect", "--profile", "corp"]);
    assert_exit(&output(disconnect).await, 0);
    let (mut proxy, _listen) = start_proxy(foreground(run.path())).await;
    let out = output(connect(run.path(), profiles.path(), "corp")).await;
    assert_exit(&out, 1);
    assert!(
        text(&out.stderr).contains("in use by `proxy --foreground`"),
        "{}",
        text(&out.stderr)
    );
    proxy.kill().expect("kill proxy");
    let _ = proxy.wait();
}

#[test]
fn connect_refuses_a_traversing_profile_name_before_starting_the_daemon() {
    let run = private_dir();
    let profiles = private_dir();
    for args in [
        &["connect", "--profile", "../x"][..],
        &["disconnect", "--profile", "../x"],
        &[
            "proxy",
            "--profile",
            "a/b",
            "--listen",
            "127.0.0.1:0",
            "--remote",
            "10.0.0.1:7",
        ],
        &[
            "proxy",
            "--foreground",
            "--profile",
            "..",
            "--listen",
            "127.0.0.1:0",
            "--remote",
            "10.0.0.1:7",
        ],
    ] {
        let out = cli(run.path(), profiles.path())
            .args(args)
            .output()
            .expect("run vpn-client");
        assert_exit(&out, 2);
        assert!(
            text(&out.stderr).contains("invalid profile name"),
            "{}",
            text(&out.stderr)
        );
    }
    let entries = std::fs::read_dir(run.path()).expect("read").count();
    assert_eq!(
        entries, 0,
        "a bad profile name reached the runtime directory"
    );
}

#[test]
fn usage_errors_exit_2_before_any_daemon_contact() {
    let run = private_dir();
    let profiles = private_dir();
    for args in [
        &["disconnect"][..],
        &["disconnect", "--profile", "a", "--all"],
        &["disconnect", "--profile", "a", "--stop"],
        &["connect"],
        &["status", "--profile", "a"],
    ] {
        let out = cli(run.path(), profiles.path())
            .args(args)
            .output()
            .expect("run vpn-client");
        assert_exit(&out, 2);
    }
    let entries = std::fs::read_dir(run.path()).expect("read").count();
    assert_eq!(entries, 0, "a usage error reached the daemon");
}

/// The daemon's resident set size with 1 and 16 WireGuard sessions, and after they end.
/// The binary has no heap profiler, so this is RSS from `/proc/<pid>/status`, not heap.
/// It prints the samples and runs only with `VPNRS_MEMORY_PROFILE=1`, on Linux.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn daemon_resident_set_with_sixteen_sessions() {
    if std::env::var_os("VPNRS_MEMORY_PROFILE").is_none_or(|v| v != "1") {
        println!("daemon RSS: skipped (set VPNRS_MEMORY_PROFILE=1 to run)");
        return;
    }
    fn vm_rss_kib(pid: u32) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
        status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .expect("VmRSS")
    }
    const SESSIONS: usize = 16;
    let run = private_dir();
    let profiles = private_dir();
    let mut peers = Vec::new();
    for i in 0..SESSIONS {
        peers.push(peer_profile(profiles.path(), &format!("p{i}")).await);
    }
    let mut guard = DaemonGuard::new(run.path());

    assert_exit(&output(connect(run.path(), profiles.path(), "p0")).await, 0);
    let pid = guard.record_pid().expect("daemon pid");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let one = vm_rss_kib(pid);
    for i in 1..SESSIONS {
        assert_exit(
            &output(connect(run.path(), profiles.path(), &format!("p{i}"))).await,
            0,
        );
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let sixteen = vm_rss_kib(pid);
    let mut all = cli(run.path(), profiles.path());
    all.args(["disconnect", "--all"]);
    assert_exit(&output(all).await, 0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let ended = vm_rss_kib(pid);
    println!(
        "daemon RSS: 1 session {one} KiB, {SESSIONS} sessions {sixteen} KiB, \
         per added session {} KiB, after disconnect --all {ended} KiB",
        (sixteen.saturating_sub(one)) / (SESSIONS as u64 - 1)
    );
}
