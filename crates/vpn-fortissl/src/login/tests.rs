use std::sync::Arc;
use std::time::Duration;

use secrecy::ExposeSecret;
use vpn_core::{OtpMode, Prompter};

use super::*;
use crate::test_support::{CONNECT_TIMEOUT, Scripted, context, context_with, drain};
use crate::testing::{CHALLENGE_GRP, CHALLENGE_MAGIC, Gateway, SERVER_NAME, Script, SecondFactor};

/// What one login attempt produced.
struct Outcome {
    result: Result<Login, VpnError>,
    events: Vec<SessionEvent>,
    asked: Vec<PromptRequest>,
}

async fn login_with(gw: &Gateway, auth: Auth, answers: Option<Arc<Scripted>>) -> Outcome {
    login_within(gw.config(auth), answers, CONNECT_TIMEOUT).await
}

/// Logs in with `config` and its own connect timeout. Tests whose gateway answers after a
/// long wait use it in real time with a short timeout: with paused time, the clock can
/// jump to the deadline while a loopback socket is still delivering (seen on macOS).
async fn login_within(
    config: crate::FortiSslConfig,
    answers: Option<Arc<Scripted>>,
    connect: Duration,
) -> Outcome {
    let endpoint = Endpoint::new(&config).unwrap();
    let prompter = answers.clone().map(|a| a as Arc<dyn Prompter>);
    let (ctx, mut events, _cancel) = context_with(prompter, connect);
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.with_margin(Duration::from_secs(1)),
    };
    let result = portal.login().await;
    Outcome {
        result,
        events: drain(&mut events),
        asked: answers.map(|a| a.asked()).unwrap_or_default(),
    }
}

fn field<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn a_password_with_reserved_characters_logs_in() {
    let gw = Gateway::start(Script {
        realm: Some("r&e=a+l%;m".into()),
        ..Script::default()
    })
    .await;
    let out = login_with(&gw, gw.password_auth(OtpMode::None), None).await;
    let login = out.result.unwrap();
    assert!(!login.injected && !login.one_time_used);
    let c = gw.counters();
    assert_eq!((c.logins, c.login_posts), (1, 1));
    assert_eq!(c.user_agent.as_deref(), Some("Mozilla/5.0 SV1"));
    let form = &c.forms[0];
    let names: Vec<&str> = form.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["ajax", "username", "realm", "credential", "just_logged_in"]
    );
    assert_eq!(field(form, "credential"), Some("p&ss=w+rd%;"));
    assert_eq!(field(form, "realm"), Some("r&e=a+l%;m"));
    assert!(out.events.is_empty());
}

#[tokio::test]
async fn a_wrong_password_is_rejected() {
    let gw = Gateway::start(Script::default()).await;
    let auth = Auth::Password {
        username: "alice".into(),
        password: SecretString::from("hunter2-wrong".to_owned()),
        otp: OtpMode::None,
    };
    let err = login_with(&gw, auth, None).await.result.unwrap_err();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
    assert!(!err.to_string().contains("hunter2"));
    assert_eq!(gw.counters().logins, 0);
}

#[tokio::test]
async fn a_token_challenge_prompts_and_echoes_the_challenge() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Token {
            code: "123456".into(),
        },
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[Some("123456")], Duration::ZERO);
    let out = login_with(&gw, gw.password_auth(OtpMode::None), Some(answers)).await;
    let login = out.result.unwrap();
    assert!(login.one_time_used);
    assert_eq!(
        out.asked,
        vec![PromptRequest::Otp {
            message: "Enter the FortiToken code".into()
        }]
    );
    let c = gw.counters();
    assert_eq!((c.logins, c.login_posts), (1, 2));
    let answer = &c.forms[1];
    let names: Vec<&str> = answer.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "username", "code", "realm", "reqid", "polid", "grp", "portal", "peer", "magic"
        ]
    );
    assert_eq!(field(answer, "grp"), Some(CHALLENGE_GRP));
    assert_eq!(field(answer, "magic"), Some(CHALLENGE_MAGIC));
}

#[tokio::test]
async fn a_refused_code_is_rejected_and_never_asked_again() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Token {
            code: "123456".into(),
        },
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[Some("999999"), Some("123456")], Duration::ZERO);
    let out = login_with(&gw, gw.password_auth(OtpMode::None), Some(answers)).await;
    let err = out.result.unwrap_err();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
    assert!(!err.to_string().contains("999999"));
    assert_eq!(out.asked.len(), 1);
}

#[tokio::test]
async fn an_approved_push_logs_in_without_a_prompt() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Push {
            approve: true,
            delay: Duration::from_millis(50),
        },
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[], Duration::ZERO);
    let out = login_with(&gw, gw.password_auth(OtpMode::None), Some(answers)).await;
    assert!(out.result.unwrap().one_time_used);
    assert!(out.asked.is_empty());
    assert_eq!(
        out.events,
        vec![SessionEvent::PushPending {
            message: "Enter the FortiToken code".into()
        }]
    );
    let answer = &gw.counters().forms[1];
    assert_eq!(field(answer, "ftmpush"), Some("1"));
    assert_eq!(field(answer, "code"), Some(""));
    assert_eq!(field(answer, "magic"), None);
}

#[tokio::test]
async fn a_denied_push_is_rejected() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Push {
            approve: false,
            delay: Duration::ZERO,
        },
        ..Script::default()
    })
    .await;
    let err = login_with(&gw, gw.password_auth(OtpMode::None), None)
        .await
        .result
        .unwrap_err();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
}

#[tokio::test]
async fn a_push_that_outlives_the_connect_deadline_is_rejected_not_retried() {
    // Real time, with a 2 s connect timeout and the shortest push_wait.
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Push {
            approve: true,
            delay: Duration::from_secs(600),
        },
        ..Script::default()
    })
    .await;
    let mut config = gw.config(gw.password_auth(OtpMode::None));
    config.push_wait = Duration::from_secs(5);
    let started = std::time::Instant::now();
    let err = login_within(config, None, Duration::from_secs(2))
        .await
        .result
        .unwrap_err();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
    // The push is not paused time: it ends at the connect deadline (2 s, less the 1 s
    // margin) plus one push_wait (5 s), and the error names that limit.
    let elapsed = started.elapsed();
    assert!(
        (Duration::from_secs(6)..Duration::from_secs(9)).contains(&elapsed),
        "{elapsed:?}"
    );
    assert!(
        err.to_string().contains("push approval timed out after 7s"),
        "{err}"
    );
}

#[tokio::test]
async fn an_announced_push_extends_the_connect_deadline_by_push_wait() {
    // Real time. Approved after 2.5 s: past the connect deadline (2 s less the 1 s
    // margin), within it plus push_wait.
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Push {
            approve: true,
            delay: Duration::from_millis(2500),
        },
        ..Script::default()
    })
    .await;
    let started = std::time::Instant::now();
    let out = login_within(
        gw.config(gw.password_auth(OtpMode::None)),
        None,
        Duration::from_secs(2),
    )
    .await;
    assert!(out.result.unwrap().one_time_used);
    assert!(started.elapsed() >= Duration::from_millis(2500));
}

#[tokio::test]
async fn an_unreachable_gateway_before_the_code_is_sent_stays_retryable() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Appended { code: "1".into() },
        ..Script::default()
    })
    .await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut config = gw.config(gw.password_auth(OtpMode::Append));
    config.gateway.port = port;
    let endpoint = Endpoint::new(&config).unwrap();
    let answers = Scripted::new(&[Some("1")], Duration::ZERO);
    let (ctx, _events, _cancel) = context(Some(answers.clone() as Arc<dyn Prompter>));
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.with_margin(Duration::from_secs(1)),
    };
    let err = portal.login().await.err().unwrap();
    // The code never left the client, so the session may retry and ask for a new one.
    assert!(matches!(err, VpnError::Io(_)), "{err}");
    assert_eq!(answers.asked().len(), 1);
    assert_eq!(gw.counters().login_posts, 0);
}

#[tokio::test]
async fn the_html_form_is_posted_back_with_the_code() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::HtmlForm {
            code: "654321".into(),
        },
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[Some("654321")], Duration::ZERO);
    let out = login_with(&gw, gw.password_auth(OtpMode::None), Some(answers)).await;
    assert!(out.result.unwrap().one_time_used);
    assert_eq!(out.asked.len(), 1);
    let answer = &gw.counters().forms[1];
    assert_eq!(field(answer, "credential"), Some("654321"));
    assert_eq!(field(answer, "magic"), Some("4-5&6"));
    assert_eq!(field(answer, "submit"), None);
}

#[tokio::test]
async fn an_appended_code_is_prompted_before_the_login() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Appended { code: "777".into() },
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[Some("777")], Duration::ZERO);
    let out = login_with(&gw, gw.password_auth(OtpMode::Append), Some(answers)).await;
    assert!(out.result.unwrap().one_time_used);
    assert_eq!(gw.counters().login_posts, 1);
}

#[tokio::test]
async fn a_dismissed_prompt_cancels_and_a_missing_prompter_rejects() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Token { code: "1".into() },
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[None], Duration::ZERO);
    let out = login_with(&gw, gw.password_auth(OtpMode::None), Some(answers)).await;
    assert!(matches!(out.result, Err(VpnError::Cancelled)));
    let out = login_with(&gw, gw.password_auth(OtpMode::None), None).await;
    assert!(matches!(out.result, Err(VpnError::Rejected(_))));
    assert_eq!(gw.counters().logins, 0);
}

#[tokio::test(start_paused = true)]
async fn a_stalled_gateway_before_the_password_is_retryable() {
    let gw = Gateway::start(Script {
        stall_handshake: true,
        ..Script::default()
    })
    .await;
    let err = login_with(&gw, gw.password_auth(OtpMode::None), None)
        .await
        .result
        .unwrap_err();
    assert!(matches!(err, VpnError::Timeout { .. }), "{err}");
    assert_eq!(gw.counters().login_posts, 0);
}

#[tokio::test]
async fn an_unreachable_gateway_is_retryable() {
    let gw = Gateway::start(Script::default()).await;
    let mut config = gw.config(gw.password_auth(OtpMode::None));
    config.gateway.port = crate::test_support::free_port();
    let endpoint = Endpoint::new(&config).unwrap();
    let (ctx, _events, _cancel) = context(None);
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.clone(),
    };
    let err = portal.login().await.unwrap_err();
    assert!(matches!(err, VpnError::Io(_)), "{err}");
}

#[tokio::test]
async fn a_slow_gateway_after_a_code_is_rejected() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Appended { code: "1".into() },
        login_delay: Duration::from_secs(600),
        ..Script::default()
    })
    .await;
    // Real time with a 2 s connect timeout: the code is sent, then the gateway stalls.
    let answers = Scripted::new(&[Some("1")], Duration::ZERO);
    let err = login_within(
        gw.config(gw.password_auth(OtpMode::Append)),
        Some(answers),
        Duration::from_secs(2),
    )
    .await
    .result
    .unwrap_err();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
    assert_eq!(gw.counters().login_posts, 1);
}

#[tokio::test]
async fn an_injected_cookie_skips_the_login() {
    let gw = Gateway::start(Script::default()).await;
    let cookie = gw.issue_cookie();
    let config = gw.config(Auth::Cookie(SecretString::from(
        cookie.expose_secret().to_owned(),
    )));
    let endpoint = Endpoint::new(&config).unwrap();
    let (ctx, _events, _cancel) = context(None);
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.clone(),
    };
    let login = portal.login().await.unwrap();
    assert!(login.injected);
    let xml = portal.tunnel_xml(&login, false).await.unwrap();
    assert_eq!(xml.address, crate::testing::ASSIGNED);
    let c = gw.counters();
    assert_eq!((c.login_posts, c.xml_fetches), (0, 1));
}

#[tokio::test]
async fn an_expired_injected_cookie_is_rejected() {
    let gw = Gateway::start(Script::default()).await;
    let config = gw.config(Auth::Cookie(SecretString::from("expired0".to_owned())));
    let endpoint = Endpoint::new(&config).unwrap();
    let (ctx, _events, _cancel) = context(None);
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.clone(),
    };
    let login = portal.login().await.unwrap();
    let err = portal.tunnel_xml(&login, false).await.unwrap_err();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
    assert!(!err.to_string().contains("expired0"));
}

#[tokio::test]
async fn an_unreachable_gateway_with_an_injected_cookie_stays_retryable() {
    let gw = Gateway::start(Script::default()).await;
    let config = gw.config(Auth::Cookie(gw.issue_cookie()));
    let endpoint = Endpoint::new(&config).unwrap();
    let (ctx, _events, _cancel) = context(None);
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: vpn_core::ConnectDeadline::new(Duration::from_millis(300), Duration::ZERO),
    };
    let login = portal.login().await.unwrap();
    gw.blackhole();
    let err = portal.tunnel_xml(&login, false).await.unwrap_err();
    // Only a refused cookie is final; the same cookie may work on the next attempt.
    assert!(!matches!(err, VpnError::Rejected(_)), "{err}");
}

#[tokio::test]
async fn malformed_configuration_is_a_retryable_error_for_a_fresh_session() {
    let gw = Gateway::start(Script {
        xml: "<sslvpn-tunnel><ipv4>".into(),
        ..Script::default()
    })
    .await;
    let config = gw.config(gw.password_auth(OtpMode::None));
    let endpoint = Endpoint::new(&config).unwrap();
    let (ctx, _events, _cancel) = context(None);
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.clone(),
    };
    let login = portal.login().await.unwrap();
    let err = portal.tunnel_xml(&login, false).await.unwrap_err();
    assert!(matches!(err, VpnError::Handshake(_)), "{err}");
}

#[test]
fn login_debug_shows_no_cookie() {
    let login = Login {
        cookie: SecretString::from("c00kie-value".to_owned()),
        injected: false,
        one_time_used: false,
    };
    assert!(!format!("{login:?}").contains("c00kie"));
    assert_eq!(SERVER_NAME, "gw.example.test");
}
