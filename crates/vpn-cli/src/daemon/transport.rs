//! The runtime directory, its lock files, and the control channel's listener and
//! connector on each OS (ADR 0010).
//!
//! Unix: a socket in a checked 0700 runtime directory, and a peer-uid check on every
//! accepted stream. Windows: a named pipe whose DACL grants only the user and SYSTEM,
//! opened by clients with identification-only impersonation.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use ring::digest;

/// Environment variable that overrides the runtime directory (tests and diagnostics).
pub const RUNTIME_DIR_ENV: &str = "VPNRS_RUNTIME_DIR";
/// Lock held by the running daemon for its whole life.
pub const LOCK_FILE: &str = "daemon.lock";
/// The daemon's process id, for diagnostics and test cleanup.
pub const PID_FILE: &str = "daemon.pid";
/// Unix socket name in the runtime directory.
#[cfg(unix)]
pub const SOCKET_FILE: &str = "control.sock";
/// Longest usable unix socket path: macOS has 104 bytes of `sun_path`, one for the NUL.
#[cfg(unix)]
const MAX_SOCKET_PATH: usize = 103;

/// The runtime directory: [`RUNTIME_DIR_ENV`] when set, else the per-OS default.
pub fn runtime_dir() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os(RUNTIME_DIR_ENV).filter(|d| !d.is_empty()) {
        let dir = PathBuf::from(dir);
        return std::path::absolute(&dir).map_err(|e| format!("{RUNTIME_DIR_ENV}: {e}"));
    }
    default_runtime_dir()
}

#[cfg(target_os = "macos")]
fn default_runtime_dir() -> Result<PathBuf, String> {
    match std::env::var_os("TMPDIR").filter(|d| !d.is_empty()) {
        Some(tmp) if Path::new(&tmp).is_absolute() => Ok(PathBuf::from(tmp).join("vpn-client")),
        _ => Ok(fallback_unix_dir()),
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_runtime_dir() -> Result<PathBuf, String> {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(xdg) if Path::new(&xdg).is_absolute() => Ok(PathBuf::from(xdg).join("vpn-client")),
        _ => Ok(fallback_unix_dir()),
    }
}

#[cfg(unix)]
fn fallback_unix_dir() -> PathBuf {
    PathBuf::from(format!(
        "/tmp/vpn-client-{}",
        rustix::process::geteuid().as_raw()
    ))
}

#[cfg(windows)]
fn default_runtime_dir() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|d| !d.is_empty())
        .map(|d| PathBuf::from(d).join("vpn-client").join("run"))
        .ok_or_else(|| format!("LOCALAPPDATA is unset; set {RUNTIME_DIR_ENV}"))
}

#[cfg(not(any(unix, windows)))]
fn default_runtime_dir() -> Result<PathBuf, String> {
    Err(format!(
        "no default runtime directory on this OS; set {RUNTIME_DIR_ENV}"
    ))
}

/// Creates the runtime directory if it is missing (mode 0700 on unix), then checks it
/// with the runtime-directory rule. Used by the daemon before it trusts anything in it.
pub fn prepare_runtime_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    check_runtime_dir(dir)
}

/// Checks the runtime directory with the runtime-directory rule.
pub fn check_runtime_dir(dir: &Path) -> Result<(), String> {
    vpn_client::platform::check_runtime_dir(dir).map_err(|e| match e {
        vpn_client::Error::Profile(message) => message,
        e => e.to_string(),
    })
}

/// Opens (creating) `path` and takes an exclusive lock on it without waiting.
/// `Ok(None)` when another handle holds the lock.
pub fn try_lock(path: &Path) -> io::Result<Option<File>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The checked runtime directory is private, so nobody else can plant a link here.
        options.mode(0o600);
    }
    let file = options.open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// `path` made absolute with every link resolved, written as users write it: on
/// Windows a drive path keeps no `\\?\` verbatim prefix, which profile loading refuses
/// in key-file paths. Other verbatim forms (UNC, devices) are left as they are.
pub fn canonical_dir(path: &Path) -> io::Result<PathBuf> {
    let canonical = std::fs::canonicalize(path)?;
    Ok(strip_verbatim_drive(canonical))
}

fn strip_verbatim_drive(path: PathBuf) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest)
            if rest.len() >= 3
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && rest[1..].starts_with(r":\") =>
        {
            PathBuf::from(rest)
        }
        _ => path,
    }
}

/// Lock file that marks one profile as in use, shared by the daemon and
/// `proxy --foreground`, so one WireGuard key never runs two sessions.
pub fn profile_lock_path(runtime_dir: &Path, profiles_dir: &Path, name: &str) -> PathBuf {
    let mut key = profiles_dir.as_os_str().as_encoded_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(name.as_bytes());
    runtime_dir.join(format!("profile-{}.lock", short_hash(&key)))
}

/// The first 16 hex digits of SHA-256 of `bytes`.
fn short_hash(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes).as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// True when a stream from `peer_uid` may use a daemon running as `euid`.
pub fn peer_allowed(peer_uid: u32, euid: u32) -> bool {
    peer_uid == euid
}

/// Whether the daemon's control endpoint and its directory still exist; the daemon
/// exits when they are gone.
pub fn endpoint_present(dir: &Path) -> bool {
    #[cfg(unix)]
    let present = dir.join(SOCKET_FILE).exists();
    #[cfg(not(unix))]
    let present = dir.join(LOCK_FILE).exists();
    dir.is_dir() && present
}

/// Human-readable name of the control endpoint, for error messages.
pub fn endpoint_name(dir: &Path) -> String {
    #[cfg(unix)]
    {
        dir.join(SOCKET_FILE).display().to_string()
    }
    #[cfg(windows)]
    {
        pipe_name(dir).unwrap_or_else(|e| format!("<pipe name unavailable: {e}>"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        dir.display().to_string()
    }
}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::path::Path;

    use tokio::net::{UnixListener, UnixStream};

    use super::{MAX_SOCKET_PATH, SOCKET_FILE, peer_allowed};

    /// A stream accepted by the daemon.
    pub type ServerStream = UnixStream;
    /// A stream opened by a client.
    pub type ClientStream = UnixStream;

    /// The daemon's listener.
    pub struct Listener {
        inner: UnixListener,
        euid: u32,
    }

    fn socket_path(dir: &Path) -> io::Result<std::path::PathBuf> {
        let path = dir.join(SOCKET_FILE);
        if path.as_os_str().len() > MAX_SOCKET_PATH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "socket path {} is longer than {MAX_SOCKET_PATH} bytes; use a shorter runtime directory",
                    path.display()
                ),
            ));
        }
        Ok(path)
    }

    /// Binds the socket. Only the instance lock holder calls this, so a socket file
    /// already present is stale and is removed first.
    pub fn bind(dir: &Path) -> io::Result<Listener> {
        use std::os::unix::fs::PermissionsExt;

        let path = socket_path(dir)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let inner = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Listener {
            inner,
            euid: rustix::process::geteuid().as_raw(),
        })
    }

    impl Listener {
        /// Accepts the next stream from the same user; streams from another uid are
        /// closed without a reply.
        pub async fn accept(&self) -> io::Result<ServerStream> {
            loop {
                let (stream, _) = self.inner.accept().await?;
                match stream.peer_cred() {
                    Ok(cred) if peer_allowed(cred.uid(), self.euid) => return Ok(stream),
                    Ok(cred) => {
                        tracing::warn!(
                            peer_uid = cred.uid(),
                            "refused a control stream from another user"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "refused a control stream without peer credentials")
                    }
                }
            }
        }
    }

    /// Connects to the daemon's socket.
    pub async fn connect(dir: &Path) -> io::Result<ClientStream> {
        UnixStream::connect(socket_path(dir)?).await
    }

    /// Removes the socket file on a clean exit.
    pub fn remove_endpoint(dir: &Path) {
        let _ = std::fs::remove_file(dir.join(SOCKET_FILE));
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;
    use std::time::Duration;

    use interprocess::os::windows::named_pipe::tokio::{DuplexPipeStream, PipeListener};
    use interprocess::os::windows::named_pipe::{PipeListenerOptions, PipeMode, pipe_mode};
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

    use super::pipe_name;

    /// A stream accepted by the daemon.
    pub type ServerStream = DuplexPipeStream<pipe_mode::Bytes>;
    /// A stream opened by a client.
    pub type ClientStream = NamedPipeClient;

    /// The daemon's listener.
    pub struct Listener {
        inner: PipeListener<pipe_mode::Bytes, pipe_mode::Bytes>,
    }

    /// Creates the pipe with a protected DACL for the user and SYSTEM only, refusing
    /// remote clients. The first instance carries `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a
    /// process that already holds the name makes this fail instead of sharing it.
    pub fn bind(dir: &Path) -> io::Result<Listener> {
        let sid = vpn_client::platform::current_user_sid_string()?;
        let sddl = format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)");
        let sddl = widestring::U16CString::from_str(&sddl)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let descriptor = SecurityDescriptor::deserialize(&sddl)?;
        let inner = PipeListenerOptions::new()
            .path(pipe_name(dir)?.as_str())
            .mode(PipeMode::Bytes)
            .accept_remote(false)
            .security_descriptor(Some(descriptor))
            .create_tokio_duplex::<pipe_mode::Bytes>()?;
        Ok(Listener { inner })
    }

    impl Listener {
        /// Accepts the next stream; the DACL already limits who can open the pipe.
        pub async fn accept(&self) -> io::Result<ServerStream> {
            self.inner.accept().await
        }
    }

    /// Opens the pipe with identification-only impersonation: a process squatting the
    /// name can learn who connected but cannot act as them.
    pub async fn connect(dir: &Path) -> io::Result<ClientStream> {
        let name = pipe_name(dir)?;
        let mut busy = 0;
        loop {
            match ClientOptions::new()
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&name)
            {
                Ok(client) => return Ok(client),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && busy < 50 => {
                    busy += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Nothing to remove: the pipe goes away with its last handle.
    pub fn remove_endpoint(_dir: &Path) {}
}

pub use imp::{ClientStream, Listener, ServerStream, bind, connect, remove_endpoint};

/// The pipe name for `dir`: the user's SID and a hash of the canonical directory, so
/// daemons with different runtime directories never share a pipe.
#[cfg(windows)]
pub fn pipe_name(dir: &Path) -> io::Result<String> {
    let sid = vpn_client::platform::current_user_sid_string()?;
    let canonical = canonical_dir(dir)?;
    let hash = short_hash(canonical.as_os_str().as_encoded_bytes());
    Ok(format!(r"\\.\pipe\vpn-client-{sid}-{hash}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbatim_drive_paths_lose_their_prefix_and_others_keep_it() {
        let strip = |p: &str| strip_verbatim_drive(PathBuf::from(p));
        assert_eq!(
            strip(r"\\?\C:\Users\a\profiles"),
            PathBuf::from(r"C:\Users\a\profiles")
        );
        assert_eq!(
            strip(r"\\?\UNC\server\share"),
            PathBuf::from(r"\\?\UNC\server\share")
        );
        assert_eq!(strip(r"\\?\Volume{x}\p"), PathBuf::from(r"\\?\Volume{x}\p"));
        assert_eq!(strip("/home/a/profiles"), PathBuf::from("/home/a/profiles"));
    }

    #[test]
    fn only_the_same_uid_may_connect() {
        assert!(peer_allowed(1000, 1000));
        assert!(!peer_allowed(1001, 1000));
        assert!(!peer_allowed(0, 1000));
    }

    #[test]
    fn profile_locks_differ_by_directory_and_name() {
        let run = Path::new("/run");
        let a = profile_lock_path(run, Path::new("/p1"), "x");
        assert_eq!(a, profile_lock_path(run, Path::new("/p1"), "x"));
        assert_ne!(a, profile_lock_path(run, Path::new("/p2"), "x"));
        assert_ne!(a, profile_lock_path(run, Path::new("/p1"), "y"));
        // The separator keeps ("/p1/x", "y") apart from ("/p1", "x/y")-like splits.
        assert_ne!(
            profile_lock_path(run, Path::new("/p1x"), "y"),
            profile_lock_path(run, Path::new("/p1"), "xy")
        );
    }

    #[test]
    fn a_held_lock_is_refused_to_a_second_handle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(LOCK_FILE);
        let first = try_lock(&path).expect("open").expect("first lock");
        assert!(
            try_lock(&path).expect("open").is_none(),
            "second lock taken"
        );
        drop(first);
        assert!(
            try_lock(&path).expect("open").is_some(),
            "lock not released"
        );
    }

    #[cfg(unix)]
    #[test]
    fn socket_paths_over_the_limit_are_refused_with_the_path() {
        let long = PathBuf::from(format!("/tmp/{}", "d".repeat(120)));
        let err = bind(&long).err().expect("long path refused");
        assert!(err.to_string().contains("longer than"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn prepare_creates_a_private_directory_and_refuses_a_loose_one() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().expect("tempdir");
        let dir = base.path().join("run");
        prepare_runtime_dir(&dir).expect("created");
        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let err = prepare_runtime_dir(&dir).expect_err("loose dir");
        assert!(err.contains("group/others"), "{err}");
    }
}
