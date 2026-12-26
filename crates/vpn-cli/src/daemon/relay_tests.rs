//! The prompt relay through the daemon's request handler, over in-memory streams, with
//! sessions of the mock engine built by a configuration factory.

use std::collections::VecDeque;
use std::sync::Mutex as StdMutex;

use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use vpn_client::{MockBehavior, MockEngine, MockPeers, PromptRequest, TunnelConfig};
use zeroize::Zeroizing;

use super::prompt_relay::{LATE_REPLY_DRAIN, reauth_message};
use super::protocol::{PromptKind, PromptReply, SecretText, VERSION_1, read_frame_at};
use super::*;
use crate::control::{self, Answerer, PromptOutcome, PromptQuestion, RequestError};

/// Every relayed answer in these tests contains this, so one search finds any leak.
const MARK: &str = "s3cret";
const PASSWORD: &str = "s3cret-password";

fn behavior(prompts: Vec<PromptRequest>) -> MockBehavior {
    MockBehavior {
        fail_first: 0,
        connect_delay: Duration::ZERO,
        tunnel: TunnelConfig {
            addresses: vec!["10.99.0.2/24".parse().unwrap()],
            dns: Vec::new(),
            mtu: 1420,
            routes: Vec::new(),
        },
        prompts,
    }
}

fn password(profile: &str) -> PromptRequest {
    PromptRequest::Secret {
        label: format!("Password for {profile}"),
    }
}

fn otp() -> PromptRequest {
    PromptRequest::Otp {
        message: "One-time code".into(),
    }
}

fn answer(id: u64, text: &str) -> PromptReply {
    PromptReply::PromptAnswer {
        id,
        text: SecretText::new(Zeroizing::new(text.to_owned())),
    }
}

/// A daemon whose profiles are mock engines asking `prompts(name)` on every attempt.
struct Harness {
    daemon: Arc<Daemon>,
    secret: Vec<u8>,
    profiles: tempfile::TempDir,
    _run: tempfile::TempDir,
    _peers: Arc<StdMutex<Vec<MockPeers>>>,
}

/// How long the first tunnel of a [`Harness::losing_tunnels`] session stays up.
const LOST_AFTER: Duration = Duration::from_millis(200);

impl Harness {
    fn new(prompts: fn(&str) -> Vec<PromptRequest>) -> Self {
        Self::build(prompts, false)
    }

    /// Sessions that rebind as the CLI's real engines do: the first tunnel of each is
    /// lost [`LOST_AFTER`] it is up, and the session reconnects through the same engine.
    fn losing_tunnels(prompts: fn(&str) -> Vec<PromptRequest>) -> Self {
        Self::build(prompts, true)
    }

    fn build(prompts: fn(&str) -> Vec<PromptRequest>, rebinding: bool) -> Self {
        let run = tempfile::tempdir().expect("runtime dir");
        let profiles = tempfile::tempdir().expect("profiles dir");
        let peers: Arc<StdMutex<Vec<MockPeers>>> = Arc::default();
        let kept = Arc::clone(&peers);
        let factory: ConfigFactory = Arc::new(move |_dir: &Path, name: &str| {
            let (mut engine, peer) = MockEngine::new(behavior(prompts(name)));
            if rebinding {
                engine = engine.rebinding(1, LOST_AFTER);
            }
            lock(&kept).push(peer);
            Ok(ConnectConfig::Mock(engine))
        });
        Harness {
            daemon: Daemon::with_factory(run.path().to_owned(), factory),
            secret: b"relay test secret".to_vec(),
            profiles,
            _run: run,
            _peers: peers,
        }
    }

    fn target(&self, name: &str) -> ProfileRef {
        ProfileRef {
            profile: name.to_owned(),
            profiles_dir: self.profiles.path().to_owned(),
            allow_outside_secrets: false,
        }
    }

    fn key(&self, name: &str) -> Key {
        session_key(&self.target(name)).ok().expect("key")
    }

    /// An authenticated stream served by the daemon's handler.
    async fn open(&self) -> DuplexStream {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let daemon = Arc::clone(&self.daemon);
        let secret = self.secret.clone();
        tokio::spawn(async move { daemon.handle(server, &secret).await });
        assert!(
            auth::challenge(&mut client, &self.secret)
                .await
                .expect("identity proof")
        );
        client
    }

    async fn send(&self, request: &Request) -> DuplexStream {
        let mut client = self.open().await;
        write_frame(&mut client, request).await.expect("send");
        client
    }

    async fn connect(&self, name: &str) -> DuplexStream {
        self.send(&Request::Connect {
            target: self.target(name),
        })
        .await
    }

    fn prompter(&self, name: &str) -> Arc<SessionPrompter> {
        lock(&self.daemon.sessions)
            .get(&self.key(name))
            .and_then(|entry| entry._prompter.clone())
            .expect("a session with a prompter")
    }
}

async fn next(stream: &mut DuplexStream) -> Response {
    read_frame(stream).await.expect("a frame from the daemon")
}

/// The id of the next frame, which must be a prompt of `kind` for `profile`.
async fn prompt(stream: &mut DuplexStream, kind: PromptKind, profile: &str) -> (u64, String) {
    match next(stream).await {
        Response::Prompt {
            id,
            kind: got,
            profile: of,
            remote,
            label,
        } => {
            assert_eq!((got, of.as_str(), remote.as_str()), (kind, profile, "mock"));
            (id, label)
        }
        other => panic!("expected a prompt, got {other:?}"),
    }
}

fn connected(response: Response) -> (SessionInfo, bool) {
    match response {
        Response::Connected { session, already } => (session, already),
        other => panic!("expected Connected, got {other:?}"),
    }
}

/// A reconnect attempt of the session's engine: a new mock attempt asking `prompts`,
/// answered by the session's own prompter, as a rebind generation is.
async fn reconnect(h: &Harness, name: &str, prompts: Vec<PromptRequest>) -> Result<Session, Error> {
    let (engine, peers) = MockEngine::new(behavior(prompts));
    lock(&h._peers).push(peers);
    let mut options = ConnectOptions::default();
    options.session.prompter = Some(h.prompter(name) as Arc<dyn Prompter>);
    h.daemon
        .client
        .connect(ConnectConfig::Mock(engine), options)
        .await
}

#[tokio::test]
async fn a_relayed_password_connects_and_the_connect_stream_then_closes() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut client = h.connect("a").await;
    let (id, label) = prompt(&mut client, PromptKind::Secret, "a").await;
    assert_eq!(label, "Password for a");
    write_frame(&mut client, &answer(id, PASSWORD))
        .await
        .unwrap();
    let (session, already) = connected(next(&mut client).await);
    assert!(!already);
    assert_eq!(session.protocol, "mock");
    assert_eq!(session.last_error, None);
    // The connect is over: nothing more reaches its stream.
    assert!(matches!(
        read_frame::<_, Response>(&mut client).await,
        Err(FrameError::Closed)
    ));
}

#[tokio::test]
async fn a_kept_password_answers_only_a_prompt_with_its_own_label() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut client = h.connect("a").await;
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    write_frame(&mut client, &answer(id, PASSWORD))
        .await
        .unwrap();
    connected(next(&mut client).await);
    drop(client);

    let other = PromptRequest::Secret {
        label: "Private key passphrase".into(),
    };
    let Err(err) = reconnect(&h, "a", vec![password("a"), other]).await else {
        panic!("the password must not answer a different secret prompt");
    };
    assert!(err.to_string().contains("cancelled"), "{err}");
    let entry = &h.daemon.status()[0];
    assert_eq!(entry.last_error, Some(reauth_message("a")));
}

/// Waits until `status` lists `name` in `state`, and returns that entry.
async fn wait_for_state(h: &Harness, name: &str, state: &str) -> SessionInfo {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = h.daemon.status();
        if let Some(entry) = status
            .iter()
            .find(|e| e.profile == name && e.state == state)
        {
            return entry.clone();
        }
        assert!(Instant::now() < deadline, "never {state}: {status:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_lost_tunnel_reconnects_with_the_relayed_password_and_asks_the_client_nothing() {
    let h = Harness::losing_tunnels(|name| vec![password(name)]);
    let mut client = h.connect("a").await;
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    write_frame(&mut client, &answer(id, PASSWORD))
        .await
        .unwrap();
    connected(next(&mut client).await);

    // The first tunnel is lost; the session establishes a second one on its own.
    let mut peers = lock(&h._peers).pop().expect("the session's engine");
    let deadline = Duration::from_secs(10);
    let first = tokio::time::timeout(deadline, peers.rx.recv()).await;
    assert!(matches!(first, Ok(Some(_))), "no first tunnel");
    let second = tokio::time::timeout(deadline, peers.rx.recv()).await;
    assert!(matches!(second, Ok(Some(_))), "the session did not rebind");
    let entry = wait_for_state(&h, "a", "connected").await;
    assert_eq!(entry.last_error, None);
    // The reconnect's password prompt was answered in the daemon: the client got no
    // frame after its response.
    assert!(matches!(
        read_frame::<_, Response>(&mut client).await,
        Err(FrameError::Closed)
    ));
    h.daemon
        .disconnect(Some(&h.target("a")))
        .await
        .ok()
        .unwrap();
}

#[tokio::test]
async fn a_lost_tunnel_that_needs_a_new_one_time_code_ends_failed_with_reauthentication() {
    let h = Harness::losing_tunnels(|name| vec![password(name), otp()]);
    let mut client = h.connect("a").await;
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    write_frame(&mut client, &answer(id, PASSWORD))
        .await
        .unwrap();
    let (code, _) = prompt(&mut client, PromptKind::Otp, "a").await;
    write_frame(&mut client, &answer(code, "s3cret-123456"))
        .await
        .unwrap();
    connected(next(&mut client).await);
    drop(client);

    // The session fails, then warns that the prompt was dismissed: the warning must not
    // replace the reason the user can act on.
    let entry = wait_for_state(&h, "a", "failed").await;
    assert_eq!(entry.last_error, Some(reauth_message("a")));
    assert!(h.daemon.is_idle());
    let names = h
        .daemon
        .disconnect(Some(&h.target("a")))
        .await
        .ok()
        .unwrap();
    assert_eq!(names, ["a"]);
    assert!(h.daemon.status().is_empty());
}

#[tokio::test]
async fn a_dismissed_prompt_fails_the_connect_and_leaves_no_session() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut client = h.connect("a").await;
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    write_frame(&mut client, &PromptReply::PromptDismiss { id })
        .await
        .unwrap();
    assert!(matches!(next(&mut client).await, Response::Error { .. }));
    assert!(h.daemon.status().is_empty());
}

#[tokio::test]
async fn a_client_that_leaves_mid_prompt_cancels_the_attempt_and_frees_the_profile() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut first = h.connect("a").await;
    prompt(&mut first, PromptKind::Secret, "a").await;
    drop(first);
    // The name lock is free again: a new connect gets its own prompt and succeeds.
    let mut second = h.connect("a").await;
    let (id, _) = prompt(&mut second, PromptKind::Secret, "a").await;
    write_frame(&mut second, &answer(id, PASSWORD))
        .await
        .unwrap();
    let (_, already) = connected(next(&mut second).await);
    assert!(!already, "the first attempt made no session");
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_prompt_is_cancelled_at_the_interactive_timeout() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut client = h.connect("a").await;
    let started = tokio::time::Instant::now();
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    assert_eq!(next(&mut client).await, Response::PromptCancel { id });
    let waited = started.elapsed();
    let timeout = ConnectOptions::default().session.interactive_timeout;
    assert!(
        waited >= timeout && waited < timeout + Duration::from_secs(5),
        "{waited:?}"
    );
    // The retry asks again with a new id; dismissing it ends the connect.
    let (retry, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    assert_ne!(retry, id);
    write_frame(&mut client, &PromptReply::PromptDismiss { id: retry })
        .await
        .unwrap();
    assert!(matches!(next(&mut client).await, Response::Error { .. }));
}

#[tokio::test]
async fn an_open_prompt_is_cancelled_before_the_final_response() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut client = h.connect("a").await;
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    // The daemon stops while the prompt is open: the connect ends without an answer.
    h.daemon.shutdown.cancel();
    assert_eq!(next(&mut client).await, Response::PromptCancel { id });
    assert!(matches!(next(&mut client).await, Response::Error { .. }));
}

#[tokio::test(start_paused = true)]
async fn a_prompt_cancelled_before_it_was_relayed_never_reaches_the_client() {
    let h = Harness::new(|_| Vec::new());
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let mut conversation = Conversation::new(server, "a");
    let prompter = SessionPrompter::new(
        "a",
        "mock".to_owned(),
        Some(conversation.relay()),
        Arc::default(),
    );
    let (engine, peers) = MockEngine::new(behavior(vec![password("a")]));
    lock(&h._peers).push(peers);
    let mut options = ConnectOptions::default();
    options.session.prompter = Some(Arc::new(prompter) as Arc<dyn Prompter>);
    let timeout = options.session.interactive_timeout;
    let daemon = Arc::clone(&h.daemon);
    let attempt = tokio::spawn(async move {
        daemon
            .client
            .connect(ConnectConfig::Mock(engine), options)
            .await
            .is_ok()
    });
    // Nobody relays yet: the first prompt waits in the queue until it times out, and
    // the retry queues a new one behind it.
    tokio::time::sleep(timeout + Duration::from_secs(1)).await;
    let answering = tokio::spawn(async move {
        let mut prompts = 0;
        loop {
            match read_frame::<_, Response>(&mut client)
                .await
                .expect("a frame")
            {
                Response::Prompt { id, .. } => {
                    prompts += 1;
                    write_frame(&mut client, &PromptReply::PromptDismiss { id })
                        .await
                        .unwrap();
                }
                Response::PromptCancel { id } => panic!("prompt {id} was relayed and cancelled"),
                _ => return prompts,
            }
        }
    });
    let connected = conversation.relay_while(attempt).await.unwrap();
    assert!(!connected, "the dismissed retry ends the connect");
    conversation
        .respond(&Response::Error {
            class: ErrorClass::Runtime,
            message: "connect cancelled".into(),
        })
        .await
        .unwrap();
    assert_eq!(answering.await.unwrap(), 1, "only the retry is relayed");
}

#[tokio::test]
async fn concurrent_connects_get_only_their_own_prompts() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut a = h.connect("a").await;
    let mut b = h.connect("b").await;
    let (id_a, label_a) = prompt(&mut a, PromptKind::Secret, "a").await;
    let (id_b, label_b) = prompt(&mut b, PromptKind::Secret, "b").await;
    assert_eq!(
        (label_a.as_str(), label_b.as_str()),
        ("Password for a", "Password for b")
    );
    write_frame(&mut b, &answer(id_b, PASSWORD)).await.unwrap();
    write_frame(&mut a, &answer(id_a, PASSWORD)).await.unwrap();
    assert_eq!(connected(next(&mut a).await).0.profile, "a");
    assert_eq!(connected(next(&mut b).await).0.profile, "b");
}

#[tokio::test]
async fn a_second_client_of_the_same_profile_waits_and_never_sees_the_prompt() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut first = h.connect("a").await;
    let (id, _) = prompt(&mut first, PromptKind::Secret, "a").await;
    let mut second = h
        .send(&Request::ProxyAttach {
            target: h.target("a"),
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: "10.99.0.1:7".parse().unwrap(),
            max_connections: NonZeroU16::new(1).unwrap(),
        })
        .await;
    // The second command waits on the profile while the first one's prompt is open.
    let waiting = tokio::time::timeout(
        Duration::from_millis(300),
        read_frame::<_, Response>(&mut second),
    )
    .await;
    assert!(waiting.is_err(), "the second client got {waiting:?}");
    write_frame(&mut first, &answer(id, PASSWORD))
        .await
        .unwrap();
    assert!(!connected(next(&mut first).await).1);
    match next(&mut second).await {
        Response::ProxyListening { session, .. } => assert_eq!(session.profile, "a"),
        other => panic!("expected ProxyListening, got {other:?}"),
    }
}

#[tokio::test]
async fn late_replies_after_proxy_listening_are_drained_without_detaching() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut client = h
        .send(&Request::ProxyAttach {
            target: h.target("a"),
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: "10.99.0.1:7".parse().unwrap(),
            max_connections: NonZeroU16::new(1).unwrap(),
        })
        .await;
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    write_frame(&mut client, &answer(id, PASSWORD))
        .await
        .unwrap();
    let listen = match next(&mut client).await {
        Response::ProxyListening { listen, .. } => listen,
        other => panic!("expected ProxyListening, got {other:?}"),
    };
    // A repeated answer and a reply to an unknown prompt, inside the drain period.
    write_frame(&mut client, &answer(id, PASSWORD))
        .await
        .unwrap();
    write_frame(&mut client, &PromptReply::PromptDismiss { id: 99 })
        .await
        .unwrap();
    tokio::time::sleep(LATE_REPLY_DRAIN + Duration::from_millis(200)).await;
    assert!(
        TcpStream::connect(listen).await.is_ok(),
        "late replies detached the proxy"
    );
    // After the drain, any byte detaches it, as before prompts existed.
    client.write_all(&[0]).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(listen).await.is_ok() {
        assert!(Instant::now() < deadline, "the proxy outlived its detach");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn an_older_client_is_refused_in_its_own_version() {
    let h = Harness::new(|_| Vec::new());
    let mut client = h.open().await;
    write_frame_at(&mut client, VERSION_1, &Request::Status)
        .await
        .unwrap();
    match read_frame_at::<_, Response>(&mut client, VERSION_1)
        .await
        .expect("a version 1 reply")
    {
        Response::Error { class, message } => {
            assert_eq!(class, ErrorClass::Usage);
            assert!(
                message.contains("control protocol 2") && message.contains("speaks 1"),
                "{message}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Answers from a script and records what it was asked.
struct Scripted {
    outcomes: StdMutex<VecDeque<PromptOutcome>>,
    asked: Arc<StdMutex<Vec<PromptQuestion>>>,
}

impl Scripted {
    fn new(outcomes: Vec<PromptOutcome>) -> (Self, Arc<StdMutex<Vec<PromptQuestion>>>) {
        let asked = Arc::default();
        let scripted = Scripted {
            outcomes: StdMutex::new(outcomes.into()),
            asked: Arc::clone(&asked),
        };
        (scripted, asked)
    }
}

impl Answerer for Scripted {
    fn answer(&self, question: &PromptQuestion) -> PromptOutcome {
        lock(&self.asked).push(question.clone());
        lock(&self.outcomes)
            .pop_front()
            .unwrap_or(PromptOutcome::Dismiss)
    }
}

#[tokio::test]
async fn the_client_answers_relayed_prompts_after_its_own_prefix() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut stream = h.open().await;
    let (answerer, asked) =
        Scripted::new(vec![PromptOutcome::Answer(Zeroizing::new(PASSWORD.into()))]);
    let request = Request::Connect {
        target: h.target("a"),
    };
    let response = control::request_with_prompts(&mut stream, &request, "a", answerer)
        .await
        .expect("connected");
    assert!(!connected(response).1);
    assert_eq!(
        *lock(&asked),
        [PromptQuestion {
            kind: PromptKind::Secret,
            text: "[vpn-client a → mock] Password for a: ".into(),
        }]
    );
}

#[tokio::test]
async fn a_prompt_the_client_cannot_answer_is_dismissed_with_its_reason() {
    let h = Harness::new(|name| vec![password(name)]);
    let mut stream = h.open().await;
    let reason = "profile needs a password; run in a terminal or add password_file";
    let (answerer, _) = Scripted::new(vec![PromptOutcome::Refuse(reason.into())]);
    let request = Request::Connect {
        target: h.target("a"),
    };
    match control::request_with_prompts(&mut stream, &request, "a", answerer).await {
        Err(RequestError::Prompt(message)) => assert_eq!(message, reason),
        other => panic!("{other:?}"),
    }
    // The dismissal ends the attempt: no session, and the profile is free again.
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.daemon.in_flight.load(Ordering::SeqCst) != 0 {
        assert!(Instant::now() < deadline, "the attempt kept running");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(h.daemon.status().is_empty());
}

/// Logs this thread's events to `path` while both returned values live.
///
/// tracing-core caches whether each callsite is enabled once for the whole process.
/// While a single dispatcher is registered, it decides that from the *registering*
/// thread's default, so a callsite first reached by a parallel test (whose thread has no
/// subscriber) is cached as disabled for this thread too and its events never reach the
/// file. A second live dispatcher makes every registration consult all registered
/// dispatchers instead; the scoped one is registered last, which re-evaluates the
/// callsites already cached before it existed.
fn log_to(path: &Path) -> (tracing::Dispatch, tracing::subscriber::DefaultGuard) {
    let other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let guard = tracing::subscriber::set_default(log::test_subscriber(path));
    (other, guard)
}

/// The log at `path` once it contains every one of `lines`, or as it is after 5 seconds.
async fn log_with(path: &Path, lines: &[&str]) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let logged = std::fs::read_to_string(path).unwrap_or_default();
        if lines.iter().all(|line| logged.contains(line)) || Instant::now() >= deadline {
            return logged;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A known answer sent through the relay (accepted, repeated late, sent for an unknown
/// prompt, or inside malformed frames) is absent from the daemon log, `status`, the
/// prompter's `Debug` and every error response; the prompt label is logged.
#[tokio::test]
async fn relayed_answers_never_reach_the_log_status_debug_or_errors() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join(LOG_FILE);
    let _log = log_to(&log_path);
    let h = Harness::new(|name| vec![password(name)]);
    let mut errors = Vec::new();

    // Accepted, after a reply to an unknown prompt and a malformed reply.
    let mut client = h.connect("a").await;
    let (id, _) = prompt(&mut client, PromptKind::Secret, "a").await;
    write_frame(&mut client, &answer(id + 100, "s3cret-unknown"))
        .await
        .unwrap();
    let malformed = format!(
        r#"{{"v":{VERSION},"body":{{"op":"prompt_answer","id":"{id}","text":"s3cret-malformed"}}}}"#
    );
    let mut frame = (malformed.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(malformed.as_bytes());
    client.write_all(&frame).await.unwrap();
    write_frame(&mut client, &answer(id, PASSWORD))
        .await
        .unwrap();
    connected(next(&mut client).await);
    let _ = write_frame(&mut client, &answer(id, "s3cret-late")).await;

    // A wrong answer for another profile, dismissed afterwards.
    let mut other = h.connect("b").await;
    let (id, _) = prompt(&mut other, PromptKind::Secret, "b").await;
    write_frame(&mut other, &answer(id + 1, "s3cret-mistyped"))
        .await
        .unwrap();
    write_frame(&mut other, &PromptReply::PromptDismiss { id })
        .await
        .unwrap();
    errors.push(next(&mut other).await);

    // A malformed prompt reply as the request itself.
    let mut first = h.open().await;
    first.write_all(&frame).await.unwrap();
    errors.push(next(&mut first).await);

    for error in &errors {
        assert!(matches!(error, Response::Error { .. }), "{error:?}");
        assert!(!format!("{error:?}").contains(MARK), "{error:?}");
    }
    let status = serde_json::to_string(&h.daemon.status()).unwrap();
    assert!(!status.contains(MARK), "{status}");
    let prompter = format!("{:?}", h.prompter("a"));
    assert!(
        !prompter.contains(MARK) && prompter.contains("<redacted>"),
        "{prompter}"
    );
    let expected = [
        "Password for a",
        "ignored a malformed frame",
        "discarded a reply to a prompt that is not open",
    ];
    // The late answer may still be in flight; the lines above are logged before the
    // responses this test has already read.
    let logged = log_with(&log_path, &expected).await;
    for line in expected {
        assert!(logged.contains(line), "{line:?} is not logged:\n{logged}");
    }
    assert!(
        !logged.contains(MARK),
        "an answer reached the log:\n{logged}"
    );
}
