//! Username/password authentication through the engine: key method 2 credentials,
//! the password prompt, `auth-token` on renegotiations and `AUTH_FAILED` handling.

use secrecy::SecretString;
use vpn_core::{PromptAnswer, PromptId, PromptRequest, Prompter};

use super::*;
use crate::testing::ServerAuth;

pub(super) const USER: &str = "alice";
pub(super) const PASSWORD: &str = "s3cret";

/// Password authentication against `remotes`, with the client certificate when
/// `with_cert`; `password: None` prompts for it.
pub(super) fn password_config(
    pki: &Pki,
    remotes: Vec<String>,
    with_cert: bool,
    password: Option<&str>,
) -> OpenVpnConfig {
    let mut c = config(pki, remotes);
    if !with_cert {
        c.client_cert = None;
    }
    c.user_auth = Some(crate::UserAuth {
        username: USER.into(),
        password: password.map(SecretString::from),
    });
    c
}

/// A server that checks `USER`/`PASSWORD`, with client certificates required when
/// `client_cert`; `tune` adjusts its checks.
pub(super) async fn spawn_auth_server(
    pki: &Pki,
    behavior: Behavior,
    client_cert: bool,
    tune: impl FnOnce(&mut ServerAuth),
) -> (SocketAddr, Arc<Mutex<Observed>>) {
    let tls = if client_cert {
        pki.server_config(&[&TLS13], None)
    } else {
        pki.server_config_without_client_auth()
    };
    let mut server = TestServer::new(tls);
    let mut auth = ServerAuth::new(USER, PASSWORD);
    tune(&mut auth);
    server.auth = Some(auth);
    spawn_test_server(server, behavior).await
}

/// Answers every prompt with `answer`, or dismisses it, and records the requests.
pub(super) struct TestPrompter {
    pub(super) answer: Option<String>,
    pub(super) asked: Mutex<Vec<PromptRequest>>,
}

impl TestPrompter {
    pub(super) fn new(answer: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            answer: answer.map(str::to_owned),
            asked: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait::async_trait]
impl Prompter for TestPrompter {
    async fn prompt(&self, _id: PromptId, request: PromptRequest) -> PromptAnswer {
        self.asked.lock().unwrap().push(request);
        match &self.answer {
            Some(a) => PromptAnswer::Text(SecretString::from(a.clone())),
            None => PromptAnswer::Dismissed,
        }
    }
}

/// Waits until the server saw `n` key method 2 exchanges.
async fn wait_for_credentials(obs: &Mutex<Observed>, n: usize) -> Vec<(u8, String, String)> {
    for _ in 0..100 {
        let seen = obs.lock().unwrap().credentials.clone();
        if seen.len() >= n {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the server saw {:?}", obs.lock().unwrap().credentials);
}

fn sent(key_id: u8, secret: &str) -> (u8, String, String) {
    (key_id, USER.into(), secret.into())
}

#[tokio::test]
async fn password_only_client_connects_without_a_certificate() {
    let pki = Pki::new();
    let (addr, obs) = spawn_auth_server(&pki, Behavior::default(), false, |_| {}).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let config = password_config(&pki, vec![addr.to_string()], false, Some(PASSWORD));
    let mut t = OpenVpnEngine::new(config)
        .unwrap()
        .connect(ctx)
        .await
        .unwrap();
    echo(&mut t.packets, ME).await;
    assert_eq!(obs.lock().unwrap().credentials, vec![sent(0, PASSWORD)]);
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// A password-only profile imported without a saved password needs a single
/// prompt, not a client key or a second prompt when the server rekeys.
#[tokio::test]
async fn prompted_password_only_session_switches_to_the_token_without_reprompting() {
    let pki = Pki::new();
    let behavior = Behavior {
        renegotiate: true,
        ..Behavior::default()
    };
    let (addr, obs) = spawn_auth_server(&pki, behavior, false, |a| a.gen_token = true).await;
    let config = password_config(&pki, vec![addr.to_string()], false, None);
    let prompter = TestPrompter::new(Some(PASSWORD));
    let (mut ctx, cancel, _events) = ctx(Duration::from_secs(10));
    ctx.prompter = Some(prompter.clone());
    let mut t = OpenVpnEngine::new(config)
        .unwrap()
        .connect(ctx)
        .await
        .unwrap();

    // The first echo triggers a server renegotiation. Wait for a full data
    // round trip on the new key rather than assuming a fixed rekey duration.
    echo(&mut t.packets, ME).await;
    assert_eq!(obs.lock().unwrap().data_key_ids, [0]);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            echo(&mut t.packets, ME).await;
            if obs.lock().unwrap().data_key_ids.last() == Some(&1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no echo on the new data key");
    assert_eq!(prompter.asked.lock().unwrap().len(), 1);
    assert_eq!(
        obs.lock().unwrap().credentials,
        [sent(0, PASSWORD), sent(1, "SESS_ID_AT_1")]
    );
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// `AUTH_FAILED` in reply to the first push request is a terminal refusal that never
/// echoes the password, and the next remote is not tried.
#[tokio::test]
async fn auth_failed_on_the_first_connect_is_terminal() {
    let pki = Pki::new();
    let (refusing, _) = spawn_auth_server(&pki, Behavior::default(), true, |a| {
        a.password = "another".into();
    })
    .await;
    let (healthy, healthy_obs) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_secs(10));
    let config = password_config(
        &pki,
        vec![refusing.to_string(), healthy.to_string()],
        true,
        Some(PASSWORD),
    );
    let err = OpenVpnEngine::new(config)
        .unwrap()
        .connect(ctx)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&err, VpnError::Rejected(m) if m.contains("AUTH_FAILED,bad credentials")),
        "{err:?}"
    );
    assert!(!err.to_string().contains(PASSWORD));
    assert_eq!(healthy_obs.lock().unwrap().client_datagrams, 0);
}

/// With `auth-gen-token`, the renegotiation's key method 2 carries the pushed token,
/// never the password, and the token the server pushes after it is taken.
#[tokio::test]
async fn renegotiation_sends_the_auth_token_instead_of_the_password() {
    let pki = Pki::new();
    let behavior = Behavior {
        renegotiate: true,
        ..Behavior::default()
    };
    let (addr, obs) = spawn_auth_server(&pki, behavior, true, |a| a.gen_token = true).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let config = password_config(&pki, vec![addr.to_string()], true, Some(PASSWORD));
    let mut t = OpenVpnEngine::new(config)
        .unwrap()
        .connect(ctx)
        .await
        .unwrap();
    for _ in 0..3 {
        echo(&mut t.packets, ME).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let seen = wait_for_credentials(&obs, 2).await;
    assert_eq!(seen, vec![sent(0, PASSWORD), sent(1, "SESS_ID_AT_1")]);
    assert_eq!(obs.lock().unwrap().data_key_ids.last(), Some(&1));
    assert!(!t.driver.is_finished());
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// The server stops accepting its tokens: the renegotiation's `AUTH_FAILED` loses the
/// tunnel, and the session rebinds with a fresh attempt that sends the password again.
#[tokio::test]
async fn a_refused_token_loses_the_tunnel_and_the_rebind_sends_the_password() {
    let pki = Pki::new();
    let (addr, _exit, accepted, log) =
        spawn_logging_reconnecting_server(&pki, vec![PUSH_REPLY.into()], |s| {
            let mut auth = ServerAuth::new(USER, PASSWORD);
            auth.gen_token = true;
            auth.reject_tokens = true;
            s.auth = Some(auth);
        })
        .await;
    let timers = RekeyTimers {
        reneg: Some(Duration::from_secs(1)),
        hand_window: Duration::from_secs(5),
        tran_window: Duration::from_secs(30),
    };
    let engine = OpenVpnEngine::new(password_config(
        &pki,
        vec![addr.to_string()],
        true,
        Some(PASSWORD),
    ))
    .unwrap()
    .with_rekey_timers(timers);
    let (tx, mut generations) = mpsc::unbounded_channel();
    let mut session = vpn_core::TunnelSession::connect_managed(
        Arc::new(engine),
        vpn_core::SessionOptions::default(),
        Arc::new(Generations(tx)),
    )
    .await
    .unwrap();
    let mut events = session.take_events().unwrap();
    let _first = generations.recv().await.unwrap();
    let mut second = tokio::time::timeout(Duration::from_secs(10), generations.recv())
        .await
        .expect("no second generation")
        .unwrap();
    echo(&mut second, ME).await;
    let seen = drain_events(&mut events);
    assert!(
        seen.contains(&SessionEvent::StateChanged(
            vpn_core::SessionState::Reconnecting { attempt: 0 }
        )),
        "{seen:?}"
    );
    let log = log.lock().unwrap().clone();
    assert_eq!(log[0], vec![sent(0, PASSWORD), sent(1, "SESS_ID_AT_1")]);
    assert_eq!(log[1][0], sent(0, PASSWORD));
    assert!(*accepted.lock().unwrap() >= 2);
    session.disconnect().await.unwrap();
}

/// No configured password: one prompt per attempt, before any packet, shared by every
/// remote the attempt tries.
#[tokio::test]
async fn the_password_is_prompted_once_per_attempt() {
    let pki = Pki::new();
    let closed = super::failover::closed_port().await;
    let (addr, obs) = spawn_auth_server(&pki, Behavior::default(), false, |_| {}).await;
    let config = password_config(
        &pki,
        vec![closed.to_string(), addr.to_string()],
        false,
        None,
    );
    let engine = OpenVpnEngine::new(config).unwrap();
    assert!(engine.needs_prompter());
    let prompter = TestPrompter::new(Some(PASSWORD));
    let (mut ctx, cancel, _events) = ctx(Duration::from_secs(10));
    ctx.prompter = Some(prompter.clone());
    let t = engine.connect(ctx).await.unwrap();
    assert_eq!(
        *prompter.asked.lock().unwrap(),
        vec![PromptRequest::Secret {
            label: "OpenVPN password for alice".into()
        }]
    );
    assert_eq!(obs.lock().unwrap().credentials, vec![sent(0, PASSWORD)]);
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_dismissed_prompt_cancels_the_attempt_before_any_packet() {
    let pki = Pki::new();
    let (addr, obs) = spawn_auth_server(&pki, Behavior::default(), false, |_| {}).await;
    let config = password_config(&pki, vec![addr.to_string()], false, None);
    let prompter = TestPrompter::new(None);
    let (mut ctx, _cancel, _events) = ctx(Duration::from_secs(10));
    ctx.prompter = Some(prompter.clone());
    let r = OpenVpnEngine::new(config).unwrap().connect(ctx).await;
    assert!(matches!(r, Err(VpnError::Cancelled)), "{:?}", r.err());
    assert_eq!(prompter.asked.lock().unwrap().len(), 1);
    assert_eq!(obs.lock().unwrap().client_datagrams, 0);
}

/// An entered password the server could never accept is refused before sending it,
/// terminally, without echoing it.
#[tokio::test]
async fn an_unusable_entered_password_is_refused() {
    let pki = Pki::new();
    let (addr, obs) = spawn_auth_server(&pki, Behavior::default(), false, |_| {}).await;
    let long = format!("{}-SECRET", "p".repeat(crate::MAX_CREDENTIAL_LEN));
    for entered in [long.as_str(), "with\0nul-SECRET"] {
        let config = password_config(&pki, vec![addr.to_string()], false, None);
        let (mut ctx, _cancel, _events) = ctx(Duration::from_secs(10));
        ctx.prompter = Some(TestPrompter::new(Some(entered)));
        let err = OpenVpnEngine::new(config)
            .unwrap()
            .connect(ctx)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(&err, VpnError::Rejected(m) if m.contains("password")),
            "{err:?}"
        );
        assert!(!err.to_string().contains("SECRET"));
    }
    assert_eq!(obs.lock().unwrap().client_datagrams, 0);
}

#[test]
fn openvpn_capabilities_include_interactive_auth() {
    assert!(OpenVpnEngine::static_capabilities().interactive_auth);
    let pki = Pki::new();
    assert!(
        !OpenVpnEngine::new(config(&pki, vec!["127.0.0.1:1194".into()]))
            .unwrap()
            .needs_prompter()
    );
}
