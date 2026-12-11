//! The per-user control daemon (ADR 0010): it holds every CLI session and serves the
//! control channel that `connect`, `status`, `disconnect` and `proxy` use.

pub mod auth;
mod log;
pub use log::LOG_FILE;
pub mod protocol;
pub mod transport;

use std::collections::HashMap;
use std::fs::File;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vpn_client::{
    ConnectConfig, ConnectOptions, Error, Profile, Session, SessionId, SessionState, VpnClient,
};

use self::protocol::{
    Drops, ErrorClass, FrameError, ProfileRef, Request, Response, SessionInfo, read_frame,
    write_frame,
};

/// Environment variable that overrides the idle timeout, in seconds (1-3600).
pub const IDLE_ENV: &str = "VPNRS_DAEMON_IDLE_SECS";
/// Time the daemon waits after its last session ends with no proxy attached.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(60);
/// How often the daemon checks that its runtime directory and endpoint still exist.
const ENDPOINT_CHECK: Duration = Duration::from_secs(5);
/// How long a stopping daemon waits for requests still running.
const IN_FLIGHT_DRAIN: Duration = Duration::from_secs(5);
/// How long a disconnect waits for relays to release the session before dropping it.
const RELEASE_WAIT: Duration = Duration::from_secs(5);

/// Runs `vpn-client daemon` and returns its exit code. Call it outside any Tokio
/// runtime: it builds its own after taking the instance lock.
pub fn main(verbose: u8) -> ExitCode {
    // A new session detaches the daemon from the terminal of the command that started
    // it. It fails only when this process already leads a group, which is harmless.
    #[cfg(unix)]
    let _ = rustix::process::setsid();
    let dir = match transport::runtime_dir() {
        Ok(dir) => dir,
        Err(e) => return fail(&e),
    };
    if let Err(e) = transport::prepare_runtime_dir(&dir) {
        return fail(&e);
    }
    // Only the lock holder may touch the secret or the socket.
    let lock = match transport::try_lock(&dir.join(transport::LOCK_FILE)) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            eprintln!("another daemon owns {}", dir.display());
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            return fail(&format!(
                "{}: {e}",
                dir.join(transport::LOCK_FILE).display()
            ));
        }
    };
    log::init(&dir, verbose);
    let idle = idle_timeout();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return fail(&format!("tokio runtime: {e}")),
    };
    let code = match runtime.block_on(serve(dir, idle)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    };
    drop(runtime);
    drop(lock);
    code
}

fn fail(message: &str) -> ExitCode {
    tracing::error!("{message}");
    eprintln!("error: {message}");
    ExitCode::from(1)
}

/// The idle timeout from [`IDLE_ENV`], or [`DEFAULT_IDLE`] when it is unset or outside
/// 1-3600 seconds.
fn idle_timeout() -> Duration {
    let value = std::env::var_os(IDLE_ENV);
    let idle = parse_idle(value.as_ref().map(|v| v.to_str().unwrap_or("")));
    if value.is_some() && idle == DEFAULT_IDLE {
        tracing::warn!("{IDLE_ENV} ignored unless it is 1-3600 seconds");
    }
    idle
}

fn parse_idle(value: Option<&str>) -> Duration {
    match value.and_then(|v| v.parse::<u64>().ok()) {
        Some(secs @ 1..=3600) => Duration::from_secs(secs),
        _ => DEFAULT_IDLE,
    }
}

/// Serves the control channel until a shutdown request, a signal, the idle timeout, or
/// the loss of the runtime directory; then disconnects every session.
async fn serve(dir: PathBuf, idle: Duration) -> Result<(), String> {
    // The pid file goes first: it marks this daemon as the directory's owner, so an
    // older daemon whose directory was replaced sees the change before it can remove
    // anything of this one's.
    let pid_path = dir.join(transport::PID_FILE);
    write_private(&pid_path, std::process::id().to_string().as_bytes())
        .map_err(|e| format!("{}: {e}", pid_path.display()))?;
    let secret = match auth::write_secret(&dir) {
        Ok(secret) => Arc::new(secret),
        Err(e) => {
            remove_own_files(&dir, false);
            return Err(e);
        }
    };
    let listener = match transport::bind(&dir) {
        Ok(listener) => listener,
        Err(e) => {
            remove_own_files(&dir, false);
            return Err(format!(
                "cannot listen on {}: {e}",
                transport::endpoint_name(&dir)
            ));
        }
    };
    let daemon = Daemon::new(dir.clone());
    tracing::info!(pid = std::process::id(), dir = %dir.display(), "daemon started");

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("SIGTERM handler: {e}"))?;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut idle_since = Some(Instant::now());
    let mut last_endpoint_check = Instant::now();
    let reason = loop {
        #[cfg(unix)]
        let terminated = terminate.recv();
        #[cfg(not(unix))]
        let terminated = std::future::pending::<Option<()>>();
        tokio::select! {
            () = daemon.shutdown.cancelled() => break "shutdown requested",
            _ = &mut ctrl_c => break "interrupted",
            _ = terminated => break "terminated",
            accepted = listener.accept() => match accepted {
                Ok(stream) => {
                    let daemon = Arc::clone(&daemon);
                    let secret = Arc::clone(&secret);
                    tokio::spawn(async move { daemon.handle(stream, &secret).await });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = tick.tick() => {
                if daemon.is_idle() {
                    let since = *idle_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= idle {
                        break "idle";
                    }
                } else {
                    idle_since = None;
                }
                if last_endpoint_check.elapsed() >= ENDPOINT_CHECK {
                    last_endpoint_check = Instant::now();
                    if !transport::endpoint_present(&dir) {
                        break "runtime directory or control endpoint removed";
                    }
                    if !owns_dir(&dir) {
                        // The directory was replaced and another daemon owns it now.
                        // This one exits and drops its sessions, so no profile runs
                        // in two daemons and no session is left unreachable.
                        break "another daemon owns the runtime directory";
                    }
                }
            }
        }
    };
    tracing::info!(reason, "daemon stopping");
    daemon.shutdown.cancel();
    drop(listener);
    // Requests still running end on the shutdown token; wait for them, so no session is
    // added after the table is drained.
    let drained = wait_until(IN_FLIGHT_DRAIN, || {
        daemon.in_flight.load(Ordering::SeqCst) == 0
    })
    .await;
    if !drained {
        tracing::warn!("requests still running at shutdown");
    }
    daemon.disconnect_all().await;
    remove_own_files(&dir, true);
    tracing::info!("daemon stopped");
    Ok(())
}

/// Writes `bytes` to `path`, creating it readable and writable by the owner only on
/// unix, like every other file in the runtime directory.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

/// Polls `done` until it holds or `limit` passes; returns its last value.
async fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while !done() {
        if start.elapsed() >= limit {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

/// Whether the runtime directory's pid file names this process. Every daemon writes
/// its pid there before anything else, and two live processes never share a pid, so
/// a different or missing pid means the directory is no longer this daemon's.
fn owns_dir(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(transport::PID_FILE))
        .is_ok_and(|pid| pid.trim() == std::process::id().to_string())
}

/// Removes the secret, the pid file and (when `endpoint`) the control endpoint, but
/// only while the directory is still this daemon's: a newer daemon's files are left
/// alone.
fn remove_own_files(dir: &Path, endpoint: bool) {
    if !owns_dir(dir) {
        tracing::info!("runtime directory has a newer owner; its files are left alone");
        return;
    }
    if endpoint {
        transport::remove_endpoint(dir);
    }
    let _ = std::fs::remove_file(auth::secret_path(dir));
    let _ = std::fs::remove_file(dir.join(transport::PID_FILE));
}

/// A session key: the canonical profiles directory and the profile name.
type Key = (PathBuf, String);

/// A live session in the table.
struct Entry {
    session: Arc<Session>,
    id: SessionId,
    started: Instant,
    /// Connected by `connect`, so it outlives any attached proxy.
    pinned: bool,
    /// Attached proxies relaying through this session.
    attaches: usize,
    /// Cancels the attached proxies when the session is disconnected.
    stop: CancellationToken,
    /// The per-profile lock, held while the session lives.
    _profile_lock: File,
}

/// A failed request, with the CLI exit class it maps to.
struct Failure {
    class: ErrorClass,
    message: String,
}

impl Failure {
    fn usage(message: impl Into<String>) -> Self {
        Failure {
            class: ErrorClass::Usage,
            message: message.into(),
        }
    }

    fn runtime(message: impl Into<String>) -> Self {
        Failure {
            class: ErrorClass::Runtime,
            message: message.into(),
        }
    }

    /// Profile errors are usage errors, as in the CLI's `failure()`.
    fn from_client(e: &Error) -> Self {
        match e {
            Error::Profile(_) => Failure::usage(e.to_string()),
            _ => Failure::runtime(e.to_string()),
        }
    }

    fn into_response(self) -> Response {
        Response::Error {
            class: self.class,
            message: self.message,
        }
    }
}

/// The daemon's state.
struct Daemon {
    runtime_dir: PathBuf,
    client: VpnClient,
    sessions: Mutex<HashMap<Key, Entry>>,
    /// Serializes connects of one profile name, so concurrent connects make one session.
    name_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    attached: AtomicUsize,
    /// Requests read and not yet answered; the daemon is not idle while one runs.
    in_flight: AtomicUsize,
    shutdown: CancellationToken,
}

/// Counts one request in [`Daemon::in_flight`] until dropped.
struct InFlight(Arc<Daemon>);

impl InFlight {
    fn new(daemon: &Arc<Daemon>) -> Self {
        daemon.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlight(Arc::clone(daemon))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Daemon {
    fn new(runtime_dir: PathBuf) -> Arc<Self> {
        Arc::new(Daemon {
            runtime_dir,
            client: VpnClient::new(),
            sessions: Mutex::new(HashMap::new()),
            name_locks: Mutex::new(HashMap::new()),
            attached: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            shutdown: CancellationToken::new(),
        })
    }

    fn is_idle(&self) -> bool {
        lock(&self.sessions).is_empty()
            && self.attached.load(Ordering::SeqCst) == 0
            && self.in_flight.load(Ordering::SeqCst) == 0
    }

    /// Authenticates to the client, then serves one request.
    async fn handle<S>(self: Arc<Self>, mut stream: S, secret: &[u8])
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        if let Err(e) = auth::prove(&mut stream, secret).await {
            tracing::debug!(error = %e, "client left before the identity proof");
            return;
        }
        let request: Request = match read_frame(&mut stream).await {
            Ok(request) => request,
            Err(FrameError::Closed | FrameError::Io(_)) => return,
            Err(e) => {
                tracing::info!(error = %e, "refused a malformed request");
                let _ =
                    write_frame(&mut stream, &Failure::usage(e.to_string()).into_response()).await;
                return;
            }
        };
        let _in_flight = InFlight::new(&self);
        let response = match request {
            Request::Connect { target } => match self.connect(&target, true).await {
                Ok((session, already)) => Response::Connected { session, already },
                Err(f) => f.into_response(),
            },
            Request::Status => Response::Sessions {
                sessions: self.status(),
            },
            Request::Disconnect { target } => match self.disconnect(target.as_ref()).await {
                Ok(profiles) => Response::Disconnected { profiles },
                Err(f) => f.into_response(),
            },
            Request::ProxyAttach {
                target,
                listen,
                remote,
                max_connections,
            } => {
                self.proxy_attach(stream, &target, listen, remote, max_connections)
                    .await;
                return;
            }
            Request::Shutdown => {
                let _ = write_frame(&mut stream, &Response::ShuttingDown).await;
                self.shutdown.cancel();
                return;
            }
        };
        let _ = write_frame(&mut stream, &response).await;
    }

    fn name_lock(&self, name: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(lock(&self.name_locks).entry(name.to_owned()).or_default())
    }

    /// Connects `target`, or returns its session when it is already up (`true`).
    /// `pin` marks the session as wanted by `connect`, so no proxy detach ends it.
    async fn connect(
        self: &Arc<Self>,
        target: &ProfileRef,
        pin: bool,
    ) -> Result<(SessionInfo, bool), Failure> {
        let key = session_key(target)?;
        let name_lock = self.name_lock(&key.1);
        let _connecting = name_lock.lock().await;
        {
            let mut sessions = lock(&self.sessions);
            if let Some(entry) = sessions.get_mut(&key) {
                entry.pinned |= pin;
                return Ok((info(&key, entry), true));
            }
            if let Some((other, _)) = sessions.keys().find(|(_, name)| *name == key.1) {
                return Err(Failure::usage(format!(
                    "profile {} is already connected from {}",
                    key.1,
                    other.display()
                )));
            }
        }
        let lock_path = transport::profile_lock_path(&self.runtime_dir, &key.1);
        let profile_lock = transport::try_lock(&lock_path)
            .map_err(|e| Failure::runtime(format!("{}: {e}", lock_path.display())))?
            .ok_or_else(|| {
                Failure::runtime(format!(
                    "profile {} is in use by `proxy --foreground`",
                    key.1
                ))
            })?;
        let config = load_connect_config(&key.0, &key.1).map_err(|e| Failure::from_client(&e))?;
        if let ConnectConfig::WireGuard(wg) = &config {
            audit_marker(&format!("endpoint/{}", wg.peer.endpoint));
        }
        audit_marker("session-begin");
        // A stopping daemon abandons the attempt instead of adding a session after it
        // has drained its table.
        let connected = tokio::select! {
            connected = connect_session(&self.client, config, ConnectOptions::default()) => connected,
            () = self.shutdown.cancelled() => {
                audit_marker("session-end");
                return Err(Failure::runtime("the daemon is stopping"));
            }
        };
        let session = connected.map_err(|e| {
            audit_marker("session-end");
            Failure::from_client(&e)
        })?;
        tracing::info!(profile = %key.1, session = %session.id(), "session connected");
        let info = self.insert(key, session, profile_lock, pin);
        Ok((info, false))
    }

    /// Adds a connected session and starts the watcher that removes it once it ends.
    fn insert(
        self: &Arc<Self>,
        key: Key,
        session: Session,
        profile_lock: File,
        pinned: bool,
    ) -> SessionInfo {
        let id = session.id();
        let state = session.watch_state();
        let entry = Entry {
            session: Arc::new(session),
            id,
            started: Instant::now(),
            pinned,
            attaches: 0,
            stop: CancellationToken::new(),
            _profile_lock: profile_lock,
        };
        let info = info(&key, &entry);
        lock(&self.sessions).insert(key.clone(), entry);
        tokio::spawn(watch_session(Arc::downgrade(self), key, id, state));
        info
    }

    /// Removes the entry for `key` if it still holds session `id`.
    fn remove_ended(&self, key: &Key, id: SessionId) {
        let removed = {
            let mut sessions = lock(&self.sessions);
            match sessions.get(key) {
                Some(entry) if entry.id == id => sessions.remove(key),
                _ => None,
            }
        };
        if let Some(entry) = removed {
            tracing::info!(
                profile = %key.1,
                session = %id,
                state = state_name(entry.session.state()),
                "session ended; removed"
            );
            entry.stop.cancel();
        }
    }

    fn status(&self) -> Vec<SessionInfo> {
        let sessions = lock(&self.sessions);
        let mut list: Vec<SessionInfo> = sessions.iter().map(|(k, e)| info(k, e)).collect();
        list.sort_by(|a, b| (&a.profile, &a.profiles_dir).cmp(&(&b.profile, &b.profiles_dir)));
        list
    }

    /// Disconnects one profile, or every session when `target` is `None`.
    async fn disconnect(&self, target: Option<&ProfileRef>) -> Result<Vec<String>, Failure> {
        let removed: Vec<(Key, Entry)> = {
            let mut sessions = lock(&self.sessions);
            match target {
                Some(target) => {
                    let key = lookup_key(target);
                    let entry = sessions.remove(&key).ok_or_else(|| {
                        Failure::runtime(format!("not connected: {}", target.profile))
                    })?;
                    vec![(key, entry)]
                }
                None => sessions.drain().collect(),
            }
        };
        let mut names = Vec::new();
        let closing = removed.into_iter().map(|(key, entry)| {
            names.push(key.1.clone());
            close(key, entry)
        });
        futures_join_all(closing).await;
        names.sort();
        Ok(names)
    }

    async fn disconnect_all(&self) {
        let _ = self.disconnect(None).await;
    }

    /// Serves a `ProxyAttach` request: a loopback listener relayed through the profile's
    /// session for as long as the client keeps `stream` open.
    async fn proxy_attach<S>(
        self: Arc<Self>,
        mut stream: S,
        target: &ProfileRef,
        listen: SocketAddr,
        remote: SocketAddr,
        max_connections: NonZeroU16,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        if let Err(e) = vpn_client::proxy::ensure_loopback(listen) {
            let _ = write_frame(&mut stream, &Failure::from_client(&e).into_response()).await;
            return;
        }
        let info = match self.connect(target, false).await {
            Ok((info, _)) => info,
            Err(f) => {
                let _ = write_frame(&mut stream, &f.into_response()).await;
                return;
            }
        };
        let key = lookup_key(target);
        let attached = {
            let mut sessions = lock(&self.sessions);
            sessions.get_mut(&key).map(|entry| {
                entry.attaches += 1;
                (Arc::clone(&entry.session), entry.stop.clone(), entry.id)
            })
        };
        let Some((session, stop, id)) = attached else {
            let failure = Failure::runtime(format!("session for {} ended", target.profile));
            let _ = write_frame(&mut stream, &failure.into_response()).await;
            return;
        };
        self.attached.fetch_add(1, Ordering::SeqCst);
        match TcpListener::bind(listen).await.and_then(|l| {
            let addr = l.local_addr()?;
            Ok((l, addr))
        }) {
            Ok((listener, addr)) => {
                let reply = Response::ProxyListening {
                    listen: addr,
                    session: info,
                };
                if write_frame(&mut stream, &reply).await.is_ok() {
                    tracing::info!(profile = %key.1, %addr, %remote, "proxy attached");
                    let closed = async {
                        // Any byte or the end of the stream detaches the proxy.
                        let mut byte = [0u8; 1];
                        let _ = stream.read(&mut byte).await;
                    };
                    let shutdown = self.shutdown.clone();
                    crate::relay::serve(&listener, &session, remote, max_connections, async {
                        tokio::select! {
                            () = closed => {}
                            () = stop.cancelled() => {}
                            () = shutdown.cancelled() => {}
                        }
                    })
                    .await;
                    tracing::info!(profile = %key.1, %addr, "proxy detached");
                }
            }
            Err(e) => {
                let failure = Failure::runtime(format!("bind {listen}: {e}"));
                let _ = write_frame(&mut stream, &failure.into_response()).await;
            }
        }
        drop(session);
        self.detach(&key, id).await;
        self.attached.fetch_sub(1, Ordering::SeqCst);
    }

    /// Ends one attachment; disconnects the session when no `connect` pinned it and no
    /// other proxy uses it.
    async fn detach(&self, key: &Key, id: SessionId) {
        let removed = {
            let mut sessions = lock(&self.sessions);
            match sessions.get_mut(key) {
                Some(entry) if entry.id == id => {
                    entry.attaches -= 1;
                    if !entry.pinned && entry.attaches == 0 {
                        sessions.remove(key)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        if let Some(entry) = removed {
            close(key.clone(), entry).await;
        }
    }
}

/// Loads profile `name` from `dir` into a connect configuration. The CLI has no way to
/// prompt yet, so a profile that would need a password or one-time code is refused
/// before any connect attempt with what to change.
pub fn load_connect_config(dir: &Path, name: &str) -> Result<ConnectConfig, Error> {
    let config = Profile::load(dir, name).and_then(Profile::into_connect_config)?;
    if config.needs_prompter() {
        return Err(Error::Profile(format!(
            "profile {name} needs a password_file (or a one-time code), and vpn-client \
             cannot prompt yet"
        )));
    }
    Ok(config)
}

/// Connects `config` through `client`: with session rebinding when the protocol supports
/// it ([`ConnectConfig::supports_rebinding`]), so a lost tunnel reconnects on the same
/// session, else with a plain connect.
pub async fn connect_session(
    client: &VpnClient,
    config: ConnectConfig,
    options: ConnectOptions,
) -> Result<Session, Error> {
    if config.supports_rebinding() {
        client.connect_rebinding(config, options).await
    } else {
        client.connect(config, options).await
    }
}

/// Waits for every future, concurrently.
async fn futures_join_all(
    futures: impl Iterator<Item = impl Future<Output = ()> + Send + 'static>,
) {
    let mut set = tokio::task::JoinSet::new();
    for future in futures {
        set.spawn(future);
    }
    while set.join_next().await.is_some() {}
}

/// Environment variable that turns on the leak-audit markers.
const AUDIT_MARKERS_ENV: &str = "VPNRS_AUDIT_MARKERS";

/// Leak-audit hook for `scripts/leak/audit.sh --daemon`: with `VPNRS_AUDIT_MARKERS=1`
/// on Linux, opens the marker path `/vpnrs-audit/<marker>` that the strace checker
/// (`scripts/leak/check-trace.py`) reads, as the library's tests do. The open fails
/// harmlessly; strace records its path. It does nothing else, and nothing at all
/// without the variable or on other systems.
fn audit_marker(marker: &str) {
    #[cfg(target_os = "linux")]
    {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *ENABLED.get_or_init(|| std::env::var_os(AUDIT_MARKERS_ENV).is_some_and(|v| v == "1")) {
            let _ = File::open(format!("/vpnrs-audit/{marker}"));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (marker, AUDIT_MARKERS_ENV);
}

/// Stops the attached proxies, waits for them to release the session, then disconnects
/// it. The per-profile lock is released last.
async fn close(key: Key, entry: Entry) {
    entry.stop.cancel();
    let deadline = Instant::now() + RELEASE_WAIT;
    let mut session = entry.session;
    loop {
        match Arc::try_unwrap(session) {
            Ok(owned) => {
                if let Err(e) = owned.disconnect().await {
                    tracing::warn!(profile = %key.1, error = %e, "disconnect failed");
                } else {
                    tracing::info!(profile = %key.1, session = %entry.id, "session disconnected");
                }
                audit_marker("session-end");
                break;
            }
            Err(shared) if Instant::now() >= deadline => {
                tracing::warn!(profile = %key.1, "relays still hold the session; dropping it");
                drop(shared);
                break;
            }
            Err(shared) => {
                session = shared;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    drop(entry._profile_lock);
}

/// Removes the session from the table once it reaches a terminal state.
async fn watch_session(
    daemon: Weak<Daemon>,
    key: Key,
    id: SessionId,
    mut state: tokio::sync::watch::Receiver<SessionState>,
) {
    loop {
        if matches!(
            *state.borrow_and_update(),
            SessionState::Disconnected | SessionState::Failed
        ) {
            break;
        }
        if state.changed().await.is_err() {
            break;
        }
    }
    if let Some(daemon) = daemon.upgrade() {
        daemon.remove_ended(&key, id);
    }
}

/// The key of a request's profile: the canonical directory must exist.
fn session_key(target: &ProfileRef) -> Result<Key, Failure> {
    // Before any lock file or name lock exists for the name.
    vpn_client::platform::check_profile_name(&target.profile).map_err(Failure::usage)?;
    if !target.profiles_dir.is_absolute() {
        return Err(Failure::usage(format!(
            "profiles directory {} is not absolute",
            target.profiles_dir.display()
        )));
    }
    let dir = transport::canonical_dir(&target.profiles_dir).map_err(|e| {
        Failure::usage(format!(
            "profiles directory {}: {e}",
            target.profiles_dir.display()
        ))
    })?;
    Ok((dir, target.profile.clone()))
}

/// The key for looking a profile up: the canonical directory when it still exists,
/// else the path as given.
fn lookup_key(target: &ProfileRef) -> Key {
    let dir = transport::canonical_dir(&target.profiles_dir)
        .unwrap_or_else(|_| target.profiles_dir.clone());
    (dir, target.profile.clone())
}

fn info(key: &Key, entry: &Entry) -> SessionInfo {
    let (inbound, outbound) = entry.session.netstack_drops();
    SessionInfo {
        profile: key.1.clone(),
        profiles_dir: display_dir(&key.0),
        session_id: entry.id.to_string(),
        state: state_name(entry.session.state()).to_owned(),
        uptime_s: entry.started.elapsed().as_secs(),
        netstack_drops: Drops { inbound, outbound },
    }
}

fn display_dir(dir: &Path) -> String {
    dir.display().to_string()
}

fn state_name(state: SessionState) -> &'static str {
    match state {
        SessionState::Connecting => "connecting",
        SessionState::Reconnecting { .. } => "reconnecting",
        SessionState::Connected => "connected",
        SessionState::Disconnecting => "disconnecting",
        SessionState::Disconnected => "disconnected",
        SessionState::Failed => "failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CLI cannot prompt yet: a profile that would need a password or one-time code
    /// is refused before connecting, saying what to change.
    #[cfg(feature = "ipsec")]
    #[test]
    fn a_profile_that_needs_a_prompt_is_refused_with_what_to_change() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let ca = &vpn_client::testing::pki::profile_pki().ca_pem;
        let profile = "protocol = \"ipsec\"\n[ipsec]\ngateway = \"192.0.2.1:4500\"\n\
                       gateway_id = \"192.0.2.1\"\nca_file = \"gw-ca.pem\"\n\
                       eap_identity = \"alice@example.com\"\n";
        for (name, contents) in [("gw-ca.pem", ca.as_str()), ("gw.toml", profile)] {
            let path = dir.path().join(name);
            std::fs::write(&path, contents).unwrap();
            // Profile files must not be writable by others, whatever the umask.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        let err = load_connect_config(dir.path(), "gw").unwrap_err();
        assert_eq!(
            err.to_string(),
            "profile error: profile gw needs a password_file (or a one-time code), and \
             vpn-client cannot prompt yet"
        );
    }

    /// A session that ends on its own (here: its parent token is cancelled, as a failed
    /// rebind or an expired tunnel would end it) leaves the table, releases its profile
    /// lock, and a new session can take the key.
    #[tokio::test]
    async fn ended_sessions_are_removed_and_release_their_profile_lock() {
        use vpn_client::{MockBehavior, MockEngine, TunnelConfig};

        let run = tempfile::tempdir().expect("tempdir");
        let daemon = Daemon::new(run.path().to_owned());
        let key: Key = (run.path().to_owned(), "mock".into());
        let lock_path = transport::profile_lock_path(run.path(), &key.1);

        let (engine, _peers) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: TunnelConfig {
                addresses: vec!["10.99.0.2/24".parse().unwrap()],
                dns: Vec::new(),
                mtu: 1420,
                routes: Vec::new(),
            },
            prompts: Vec::new(),
        });
        let cancel = CancellationToken::new();
        let mut options = ConnectOptions::default();
        options.session.cancel = cancel.clone();
        let session = daemon
            .client
            .connect(ConnectConfig::Mock(engine), options)
            .await
            .expect("mock connect");
        let profile_lock = transport::try_lock(&lock_path)
            .expect("open")
            .expect("lock");
        daemon.insert(key.clone(), session, profile_lock, true);
        assert_eq!(daemon.status().len(), 1);
        assert!(transport::try_lock(&lock_path).expect("open").is_none());

        cancel.cancel();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !daemon.status().is_empty() {
            assert!(Instant::now() < deadline, "ended session still listed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(daemon.is_idle());
        assert!(
            transport::try_lock(&lock_path).expect("open").is_some(),
            "profile lock not released"
        );
    }

    /// A session that loses its tunnel stays listed while it reconnects
    /// (`Reconnecting`, `Connecting`, `Connected` again) and leaves the table only once
    /// it reaches `Failed`. The watcher here follows a scripted state sequence of the
    /// session it guards, as a rebinding session would publish it.
    #[tokio::test]
    async fn reconnecting_sessions_stay_listed_until_they_fail() {
        use vpn_client::{MockBehavior, MockEngine, TunnelConfig};

        let run = tempfile::tempdir().expect("tempdir");
        let daemon = Daemon::new(run.path().to_owned());
        let key: Key = (run.path().to_owned(), "mock".into());
        let lock_path = transport::profile_lock_path(run.path(), &key.1);
        let (engine, _peers) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: TunnelConfig {
                addresses: vec!["10.99.0.2/24".parse().unwrap()],
                dns: Vec::new(),
                mtu: 1420,
                routes: Vec::new(),
            },
            prompts: Vec::new(),
        });
        let config = ConnectConfig::Mock(engine);
        assert!(
            !config.supports_rebinding(),
            "mock connects without rebinding"
        );
        let session = connect_session(&daemon.client, config, ConnectOptions::default())
            .await
            .expect("mock connect");
        let id = session.id();
        let profile_lock = transport::try_lock(&lock_path)
            .expect("open")
            .expect("lock");
        daemon.insert(key.clone(), session, profile_lock, true);

        let (state_tx, state_rx) = tokio::sync::watch::channel(SessionState::Connected);
        let watcher = tokio::spawn(watch_session(
            Arc::downgrade(&daemon),
            key.clone(),
            id,
            state_rx,
        ));
        for state in [
            SessionState::Reconnecting { attempt: 0 },
            SessionState::Connecting,
            SessionState::Reconnecting { attempt: 1 },
            SessionState::Connecting,
            SessionState::Connected,
        ] {
            state_tx.send(state).expect("watcher alive");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(daemon.status().len(), 1, "removed while {state:?}");
            assert!(!watcher.is_finished(), "watcher stopped at {state:?}");
        }
        state_tx.send(SessionState::Failed).expect("watcher alive");
        tokio::time::timeout(Duration::from_secs(5), watcher)
            .await
            .expect("watcher did not stop on Failed")
            .expect("watcher panicked");
        assert!(daemon.status().is_empty(), "failed session still listed");
        let deadline = Instant::now() + Duration::from_secs(5);
        while transport::try_lock(&lock_path).expect("open").is_none() {
            assert!(Instant::now() < deadline, "profile lock not released");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn idle_overrides_outside_one_to_3600_seconds_are_ignored() {
        assert_eq!(parse_idle(None), DEFAULT_IDLE);
        assert_eq!(parse_idle(Some("2")), Duration::from_secs(2));
        assert_eq!(parse_idle(Some("3600")), Duration::from_secs(3600));
        for bad in ["0", "3601", "-1", "x", ""] {
            assert_eq!(parse_idle(Some(bad)), DEFAULT_IDLE, "{bad}");
        }
    }
}
