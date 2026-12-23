//! Shared fixtures for the daemon tests: WireGuard profiles backed by in-process
//! `TestPeer`s, a private runtime directory per test, and a guard that stops the
//! daemon when the test ends.

#![allow(dead_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tempfile::TempDir;
use vpn_cli::control::{self, Spawn};
use vpn_cli::daemon::protocol::{ProfileRef, Request, Response};
use vpn_cli::daemon::transport;
use vpn_wireguard::testing::TestPeer;
use vpn_wireguard::{PrivateKey, PublicKey};

/// The `vpn-client` binary under test.
pub fn exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vpn-client"))
}

/// How to start the daemon from a test, with extra environment.
pub fn spawn_with(env: &[(&str, &str)]) -> Spawn {
    Spawn {
        exe: exe(),
        verbose: 2,
        env: env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect(),
    }
}

/// A private directory (0700 on unix whatever the umask; the user's temp ACL on
/// Windows), for runtime and profiles directories.
pub fn private_dir() -> TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("vr");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().expect("runtime tempdir")
}

/// Writes `<dir>/<name>.toml` and its key file for a new client key, starts a
/// `TestPeer` that accepts that key, and returns the peer.
pub async fn peer_profile(dir: &Path, name: &str) -> TestPeer {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).expect("random key");
    let private_b64 = STANDARD.encode(secret);
    let private = PrivateKey::from_base64(&private_b64).expect("private key");
    let peer = TestPeer::start(private.public_key()).await;
    write_profile(dir, name, &private_b64, &peer.public_key, peer.addr.port());
    peer
}

/// Writes a WireGuard profile for `name` whose peer never answers: its endpoint is a
/// loopback UDP socket that is bound but never read. Keep the socket while the test runs.
pub fn silent_profile(dir: &Path, name: &str) -> std::net::UdpSocket {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).expect("random key");
    let private_b64 = STANDARD.encode(secret);
    let peer = PrivateKey::from_base64(&STANDARD.encode([7u8; 32]))
        .expect("peer key")
        .public_key();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind silent peer");
    let port = socket.local_addr().expect("addr").port();
    write_profile(dir, name, &private_b64, &peer, port);
    socket
}

/// Writes a WireGuard profile for `name` that points at a peer on loopback `port`.
pub fn write_profile(dir: &Path, name: &str, private_b64: &str, peer: &PublicKey, port: u16) {
    let key_path = dir.join(format!("{name}.key"));
    std::fs::write(&key_path, private_b64).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod key");
    }
    let profile = format!(
        r#"protocol = "wireguard"

[wireguard]
private_key_file = "{name}.key"
addresses = ["10.99.0.2/24"]

[wireguard.peer]
public_key = "{}"
endpoint = "127.0.0.1:{port}"
allowed_ips = ["10.99.0.0/24"]
"#,
        peer.to_base64()
    );
    let profile_path = dir.join(format!("{name}.toml"));
    std::fs::write(&profile_path, profile).expect("write profile");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod profile");
    }
}

/// Writes an IPsec profile `name` with no password file, so every connect attempt
/// prompts for the password before it sends anything to its (unreachable) gateway.
#[cfg(feature = "ipsec")]
pub fn prompted_ipsec_profile(dir: &Path, name: &str) {
    let ca = &vpn_client::testing::pki::profile_pki().ca_pem;
    let profile = format!(
        "protocol = \"ipsec\"\n[ipsec]\ngateway = \"192.0.2.1:4500\"\n\
         gateway_id = \"192.0.2.1\"\nca_file = \"{name}-ca.pem\"\n\
         eap_identity = \"alice@example.com\"\n"
    );
    for (file, contents) in [
        (format!("{name}-ca.pem"), ca.as_str()),
        (format!("{name}.toml"), profile.as_str()),
    ] {
        let path = dir.join(file);
        std::fs::write(&path, contents).expect("write profile file");
        // Profile files must not be writable by others, whatever the umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("chmod profile file");
        }
    }
}

/// A profile reference for requests.
pub fn target(dir: &Path, name: &str) -> ProfileRef {
    ProfileRef {
        profile: name.to_owned(),
        profiles_dir: dir.to_owned(),
        allow_outside_secrets: false,
    }
}

/// Opens an authenticated stream (starting the daemon if needed) and sends `request`.
pub async fn ask(dir: &Path, spawn: &Spawn, request: &Request) -> Response {
    let mut stream = control::open_or_spawn(dir, spawn)
        .await
        .unwrap_or_else(|e| panic!("open control stream: {e}"));
    control::request(&mut stream, request)
        .await
        .unwrap_or_else(|e| panic!("request {request:?}: {e}"))
}

/// The daemon's process id from its pid file, once it has written it.
pub fn daemon_pid(dir: &Path) -> Option<u32> {
    std::fs::read_to_string(dir.join(transport::PID_FILE))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Whether process `pid` still runs.
pub fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(windows)]
    {
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")))
    }
}

/// Kills process `pid` without waiting for it to clean up.
pub fn kill(pid: u32) {
    #[cfg(unix)]
    let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
    #[cfg(windows)]
    let _ = Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .output();
}

/// Waits up to `limit` for `done`.
pub async fn wait_for(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    done()
}

/// Stops the daemon of a runtime directory when dropped: a `Shutdown` request first,
/// then a kill of every pid it recorded, so no test leaves a daemon behind.
pub struct DaemonGuard {
    dir: PathBuf,
    pids: Vec<u32>,
}

impl DaemonGuard {
    pub fn new(dir: &Path) -> Self {
        DaemonGuard {
            dir: dir.to_owned(),
            pids: Vec::new(),
        }
    }

    /// Records the current daemon's pid, so it is killed even after its pid file is gone.
    pub fn record_pid(&mut self) -> Option<u32> {
        let pid = daemon_pid(&self.dir)?;
        if !self.pids.contains(&pid) {
            self.pids.push(pid);
        }
        Some(pid)
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.record_pid();
        let dir = self.dir.clone();
        // A runtime of its own: drop may run inside the test's runtime.
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                if let Ok(mut stream) = control::open(&dir).await {
                    let _ = control::request(&mut stream, &Request::Shutdown).await;
                }
            });
        })
        .join();
        let deadline = Instant::now() + Duration::from_secs(5);
        for &pid in &self.pids {
            while process_alive(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            if process_alive(pid) {
                kill(pid);
            }
        }
    }
}
