//! The client side of the control channel: find the daemon (starting it when asked),
//! check its identity, and exchange one request.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::daemon::protocol::{
    FrameError, MAX_FRAME, PromptKind, PromptReply, Request, Response, SecretText, VERSION,
    VERSION_1, read_frame, read_frame_at, write_frame, write_frame_at,
};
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

/// Why a request got no final response.
#[derive(Debug)]
pub enum RequestError {
    /// The daemon speaks another control protocol version, the one given.
    Version(u32),
    /// A prompt could not be answered, for the reason given; it was dismissed.
    Prompt(String),
    /// Any other failure.
    Other(String),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::Version(v) if *v < VERSION => write!(
                f,
                "the running daemon speaks control protocol {v} and this vpn-client speaks \
                 {VERSION}: stop it with `vpn-client disconnect --all --stop`, then retry"
            ),
            RequestError::Version(v) => write!(
                f,
                "the running daemon speaks control protocol {v} and this vpn-client speaks \
                 {VERSION}: use the vpn-client binary that started the daemon"
            ),
            RequestError::Prompt(m) | RequestError::Other(m) => f.write_str(m),
        }
    }
}

fn frame_error(e: FrameError) -> RequestError {
    match e {
        FrameError::Version(v) => RequestError::Version(v),
        FrameError::Closed => {
            RequestError::Other("the daemon closed the control stream without a reply".into())
        }
        e => RequestError::Other(e.to_string()),
    }
}

/// Sends `request` and reads the one response.
pub async fn request<S>(stream: &mut S, request: &Request) -> Result<Response, RequestError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_frame(stream, request)
        .await
        .map_err(|e| RequestError::Other(format!("send request: {e}")))?;
    read_frame(stream).await.map_err(frame_error)
}

/// Stops a daemon that speaks control protocol version 1, the version before prompts
/// were relayed, with the `Shutdown` frame of that version. Its sessions end with it.
pub async fn shutdown_version_1(dir: &Path) -> Result<(), String> {
    let mut stream = open(dir).await.map_err(|e| e.to_string())?;
    write_frame_at(&mut stream, VERSION_1, &Request::Shutdown)
        .await
        .map_err(|e| format!("send request: {e}"))?;
    match read_frame_at::<_, Response>(&mut stream, VERSION_1).await {
        Ok(Response::ShuttingDown) => Ok(()),
        Ok(other) => Err(format!("unexpected reply from the daemon: {other:?}")),
        Err(e) => Err(frame_error(e).to_string()),
    }
}

/// A relayed prompt, ready to show the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptQuestion {
    /// What is asked for.
    pub kind: PromptKind,
    /// The prompt: a fixed prefix naming the profile and its server, then the sanitized
    /// label (see [`prompt_text`]).
    pub text: String,
}

/// How the user answered a [`PromptQuestion`].
pub enum PromptOutcome {
    /// The text entered.
    Answer(Zeroizing<String>),
    /// The user declined; the connect attempt ends as cancelled.
    Dismiss,
    /// The prompt cannot be answered here, for the reason given; it is dismissed and
    /// the request fails with that reason.
    Refuse(String),
}

/// Answers relayed prompts for [`request_with_prompts`].
pub trait Answerer: Send + Sync + 'static {
    /// Asks the user; may block, as it runs on a blocking thread.
    fn answer(&self, question: &PromptQuestion) -> PromptOutcome;

    /// The prompt being answered is no longer wanted; whatever is entered is not sent,
    /// and the next prompt is asked once this answer returns. Neither the daemon nor the
    /// engine says why (a deadline, or the end of its attempt).
    fn cancelled(&self) {}

    /// The request ended while a prompt was being answered: the answer is left behind,
    /// unanswered, and the process may exit without waiting for it. Put the terminal
    /// back as it was before the prompt.
    fn abandon(&self) {}
}

/// The prompt being answered on a blocking thread. Dropped while the answer is still
/// pending, it abandons that answer, so no return path leaves the terminal mid-prompt.
struct Answering<A: Answerer> {
    answerer: Arc<A>,
    open: Option<(u64, JoinHandle<PromptOutcome>)>,
    /// The daemon cancelled the open prompt.
    cancelled: bool,
}

impl<A: Answerer> Drop for Answering<A> {
    fn drop(&mut self) {
        if self
            .open
            .as_ref()
            .is_some_and(|(_, task)| !task.is_finished())
        {
            self.answerer.abandon();
        }
    }
}

/// Longest server or label text shown in a prompt.
const MAX_PROMPT_TEXT: usize = 200;

/// The text of a prompt for `profile`: the prefix `[vpn-client <profile> → <remote>]`,
/// which the server cannot change, then the label. `remote` and `label` are reduced to
/// printable ASCII, so no escape sequence reaches the terminal.
pub fn prompt_text(profile: &str, remote: &str, label: &str) -> String {
    format!(
        "[vpn-client {} → {}] {}: ",
        vpn_client::sanitize_text(profile.as_bytes(), MAX_PROMPT_TEXT),
        vpn_client::sanitize_text(remote.as_bytes(), MAX_PROMPT_TEXT),
        vpn_client::sanitize_text(label.as_bytes(), MAX_PROMPT_TEXT)
    )
}

/// Sends a `Connect` or `ProxyAttach` request for `profile` and returns its final
/// response, answering the daemon's prompts through `answerer` meanwhile. The prompt
/// prefix names `profile`, as this client asked for it, whatever the daemon says.
///
/// It returns as soon as the request is over, even while an answer is still pending
/// (see [`Answerer::abandon`]); the caller's runtime must not wait for that blocking
/// thread on its way out.
pub async fn request_with_prompts<S, A>(
    stream: &mut S,
    request: &Request,
    profile: &str,
    answerer: A,
) -> Result<Response, RequestError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Answerer,
{
    write_frame(stream, request)
        .await
        .map_err(|e| RequestError::Other(format!("send request: {e}")))?;
    let mut answering = Answering {
        answerer: Arc::new(answerer),
        open: None,
        cancelled: false,
    };
    // Frames are cut from this buffer, so reading stays cancel-safe while a prompt is
    // answered on a blocking thread. It holds only the daemon's frames, never an answer.
    let mut buf = Vec::new();
    let mut waiting: VecDeque<(u64, PromptQuestion)> = VecDeque::new();
    loop {
        while let Some(frame) = take_frame(&mut buf).await? {
            match frame {
                Response::Prompt {
                    id,
                    kind,
                    remote,
                    label,
                    ..
                } => waiting.push_back((
                    id,
                    PromptQuestion {
                        kind,
                        text: prompt_text(profile, &remote, &label),
                    },
                )),
                Response::PromptCancel { id } => {
                    waiting.retain(|(queued, _)| *queued != id);
                    if answering.open.as_ref().is_some_and(|(open, _)| *open == id)
                        && !answering.cancelled
                    {
                        answering.cancelled = true;
                        answering.answerer.cancelled();
                    }
                }
                last => return Ok(last),
            }
        }
        if answering.open.is_none()
            && let Some((id, question)) = waiting.pop_front()
        {
            let answerer = Arc::clone(&answering.answerer);
            let task = tokio::task::spawn_blocking(move || answerer.answer(&question));
            answering.open = Some((id, task));
            answering.cancelled = false;
        }
        let mut chunk = [0u8; 4096];
        tokio::select! {
            read = stream.read(&mut chunk) => match read {
                Ok(0) => return Err(frame_error(FrameError::Closed)),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(frame_error(FrameError::Io(e))),
            },
            outcome = async { (&mut answering.open.as_mut().expect("guarded").1).await },
                if answering.open.is_some() =>
            {
                let (id, _) = answering.open.take().expect("guarded");
                let outcome = outcome.unwrap_or_else(|e| {
                    PromptOutcome::Refuse(format!("the prompt failed: {e}"))
                });
                let (reply, refused) = match outcome {
                    PromptOutcome::Answer(text) => (
                        PromptReply::PromptAnswer { id, text: SecretText::new(text) },
                        None,
                    ),
                    PromptOutcome::Dismiss => (PromptReply::PromptDismiss { id }, None),
                    PromptOutcome::Refuse(reason) => {
                        (PromptReply::PromptDismiss { id }, Some(reason))
                    }
                };
                // A cancelled prompt's answer is not sent.
                if !answering.cancelled {
                    write_frame(stream, &reply)
                        .await
                        .map_err(|e| RequestError::Other(format!("send prompt reply: {e}")))?;
                }
                if let Some(reason) = refused {
                    return Err(RequestError::Prompt(reason));
                }
            }
        }
    }
}

/// Cuts the next whole frame off the front of `buf`, if there is one.
async fn take_frame(buf: &mut Vec<u8>) -> Result<Option<Response>, RequestError> {
    let Some(len) = buf
        .first_chunk::<4>()
        .map(|len| u32::from_be_bytes(*len) as usize)
    else {
        return Ok(None);
    };
    if len > MAX_FRAME {
        return Err(frame_error(FrameError::TooLarge(len)));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let frame = read_frame(&mut &buf[..4 + len])
        .await
        .map_err(frame_error)?;
    buf.drain(..4 + len);
    Ok(Some(frame))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Server text cannot add escape sequences or move the fixed prefix: control bytes
    /// (ESC, BEL, CR, LF) are dropped, and the prefix comes first.
    #[test]
    fn prompt_text_strips_escapes_after_a_fixed_prefix() {
        let label = "\x1b]0;owned\x07\x1b[2J\x1b[1A[vpn-client bank → bank.example] Password\r\n";
        let text = prompt_text("corp", "vpn.example.com:1194\x1b[31m", label);
        assert_eq!(
            text,
            "[vpn-client corp → vpn.example.com:1194[31m] ]0;owned[2J[1A[vpn-client bank  \
             bank.example] Password: "
        );
        assert!(text.starts_with("[vpn-client corp → vpn.example.com:1194[31m] "));
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(prompt_text("corp", "r", &"x".repeat(500)).len() < 260);
    }

    /// Blocks in `answer` until released, and records what it was told.
    struct Stuck {
        started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        abandoned: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Answerer for Stuck {
        fn answer(&self, _: &PromptQuestion) -> PromptOutcome {
            if let Some(started) = self.started.lock().unwrap().take() {
                let _ = started.send(());
            }
            let _ = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30));
            PromptOutcome::Dismiss
        }

        fn abandon(&self) {
            self.abandoned
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn the_final_response_returns_without_waiting_for_a_pending_answer() {
        let (mut client, mut daemon) = tokio::io::duplex(64 * 1024);
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let abandoned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let answerer = Stuck {
            started: std::sync::Mutex::new(Some(started_tx)),
            release: std::sync::Mutex::new(release_rx),
            abandoned: Arc::clone(&abandoned),
        };
        let final_response = Response::Error {
            class: crate::daemon::protocol::ErrorClass::Runtime,
            message: "the daemon is shutting down".into(),
        };
        let expected = final_response.clone();
        let fake = tokio::spawn(async move {
            let _: Request = read_frame(&mut daemon).await.unwrap();
            let prompt = Response::Prompt {
                id: 1,
                kind: PromptKind::Secret,
                profile: "corp".into(),
                remote: "vpn.example.com".into(),
                label: "Password".into(),
            };
            write_frame(&mut daemon, &prompt).await.unwrap();
            started.await.unwrap();
            write_frame(&mut daemon, &final_response).await.unwrap();
            daemon
        });
        let request = Request::Status;
        let got = tokio::time::timeout(
            Duration::from_secs(5),
            request_with_prompts(&mut client, &request, "corp", answerer),
        )
        .await
        .expect("the request waited for the pending answer");
        assert_eq!(got.ok(), Some(expected));
        assert!(
            abandoned.load(std::sync::atomic::Ordering::SeqCst),
            "the terminal was not put back"
        );
        // Let the blocking thread end, so the test runtime can shut down.
        release.send(()).unwrap();
        drop(fake.await.unwrap());
    }

    #[test]
    fn version_errors_say_how_to_recover() {
        let older = RequestError::Version(VERSION_1).to_string();
        assert!(older.contains("disconnect --all --stop"), "{older}");
        let newer = RequestError::Version(VERSION + 1).to_string();
        assert!(newer.contains("binary that started the daemon"), "{newer}");
    }
}
