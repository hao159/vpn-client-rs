//! The client side of the control channel: find the daemon (starting it when asked),
//! check its identity, and exchange one request.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::daemon::protocol::{FrameError, Request, Response, read_frame, write_frame};
use crate::daemon::{auth, transport};

pub use crate::daemon::transport::ClientStream;

/// How long a client waits for a starting daemon to answer and prove its identity.
pub const START_WINDOW: Duration = Duration::from_secs(5);

/// How to start the daemon.
#[derive(Clone, Debug)]
pub struct Spawn {
    /// The `vpn-client` binary.
    pub exe: PathBuf,
    /// `-v` count passed to the daemon (log level of `daemon.log`).
    pub verbose: u8,
    /// Extra environment for the daemon, such as `VPNRS_DAEMON_IDLE_SECS`.
    pub env: Vec<(OsString, OsString)>,
}

/// Why no authenticated control stream was opened.
#[derive(Debug)]
pub enum ControlError {
    /// No daemon answers in the runtime directory.
    NotRunning,
    /// A process answers on the control endpoint but cannot prove the daemon secret.
    Identity(String),
    /// Any other failure.
    Other(String),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::NotRunning => f.write_str("the daemon is not running"),
            ControlError::Identity(m) | ControlError::Other(m) => f.write_str(m),
        }
    }
}

fn not_running(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

/// Opens an authenticated stream to a running daemon; never starts one.
pub async fn open(dir: &Path) -> Result<ClientStream, ControlError> {
    if !dir.exists() {
        return Err(ControlError::NotRunning);
    }
    transport::check_runtime_dir(dir).map_err(ControlError::Other)?;
    if !auth::secret_path(dir).exists() {
        return Err(ControlError::NotRunning);
    }
    let mut stream = transport::connect(dir).await.map_err(|e| {
        if not_running(&e) {
            ControlError::NotRunning
        } else {
            ControlError::Other(format!("{}: {e}", transport::endpoint_name(dir)))
        }
    })?;
    // Read after connecting: a daemon that replaced the secret since is still checked
    // against the file it wrote.
    let secret = auth::read_secret(dir).map_err(ControlError::Other)?;
    let identity_failure = || {
        ControlError::Identity(format!(
            "the process behind {} failed the daemon identity check; another process may be holding it",
            transport::endpoint_name(dir)
        ))
    };
    match auth::challenge(&mut stream, &secret).await {
        Ok(true) => Ok(stream),
        Ok(false) => Err(identity_failure()),
        Err(e) if not_running(&e) => Err(ControlError::NotRunning),
        Err(_) => Err(identity_failure()),
    }
}

/// Opens an authenticated stream, starting the daemon when none runs. A failed
/// identity check is retried within [`START_WINDOW`], since a new daemon may still be
/// writing its secret.
pub async fn open_or_spawn(dir: &Path, spawn: &Spawn) -> Result<ClientStream, ControlError> {
    match open(dir).await {
        Ok(stream) => return Ok(stream),
        Err(ControlError::NotRunning) => spawn_daemon(spawn, dir).map_err(|e| {
            ControlError::Other(format!("start daemon {}: {e}", spawn.exe.display()))
        })?,
        Err(ControlError::Identity(_)) => {}
        Err(e) => return Err(e),
    }
    let deadline = Instant::now() + START_WINDOW;
    loop {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let result = open(dir).await;
        match result {
            Ok(stream) => return Ok(stream),
            Err(ControlError::NotRunning | ControlError::Identity(_))
                if Instant::now() < deadline => {}
            Err(ControlError::NotRunning) => {
                return Err(ControlError::Other(format!(
                    "the daemon did not start within {} s; see {}",
                    START_WINDOW.as_secs(),
                    dir.join(crate::daemon::LOG_FILE).display()
                )));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Sends `request` and reads the one response.
pub async fn request(stream: &mut ClientStream, request: &Request) -> Result<Response, String> {
    write_frame(stream, request)
        .await
        .map_err(|e| format!("send request: {e}"))?;
    read_frame(stream).await.map_err(|e| match e {
        FrameError::Closed => "the daemon closed the control stream without a reply".to_owned(),
        e => e.to_string(),
    })
}

/// Starts `vpn-client daemon` detached from this process: null stdio, its own session
/// on unix, no console window and its own process group on Windows.
pub fn spawn_daemon(spawn: &Spawn, dir: &Path) -> io::Result<()> {
    let mut command = Command::new(&spawn.exe);
    command.arg("daemon");
    for _ in 0..spawn.verbose {
        command.arg("-v");
    }
    command
        .env(transport::RUNTIME_DIR_ENV, dir)
        .envs(spawn.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    command.current_dir("/");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};

        command
            .current_dir(std::env::temp_dir())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        // Children inherit every inheritable handle: without this the daemon would keep
        // the caller's stdout and stderr pipes open for as long as it runs.
        vpn_client::platform::disinherit_std_handles();
    }
    let mut child = command.spawn()?;
    // Reap the child when it exits, so a long-lived caller keeps no zombie.
    std::thread::spawn(move || child.wait());
    Ok(())
}
