use std::sync::Arc;

use vpn_core::Prompter;

use super::*;
use crate::config::Auth;
use crate::test_support::{CONNECT_TIMEOUT, Scripted, context, context_with, drain, free_port};
use crate::testing::{Gateway, Script, browser_callback};

fn head(path: &str, host: &str, dest: Option<&str>) -> Vec<u8> {
    let mut s = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(d) = dest {
        s.push_str(&format!("Sec-Fetch-Dest: {d}\r\n"));
    }
    s.push_str("\r\n");
    s.into_bytes()
}

#[test]
fn a_document_navigation_with_a_good_id_is_accepted() {
    for (host, dest) in [
        ("127.0.0.1:8020", Some("document")),
        ("localhost:8020", None),
        ("LOCALHOST:8020", Some("Document")),
    ] {
        let id = check_callback(&head("/?id=abc-1._~", host, dest), 8020).unwrap();
        assert_eq!(id.expose_secret(), "abc-1._~");
    }
    let id = check_callback(&head("/?x=1&id=z&y=2", "127.0.0.1:8020", None), 8020).unwrap();
    assert_eq!(id.expose_secret(), "z");
}

#[test]
fn hostile_or_malformed_callbacks_are_refused() {
    let bad = |path: &str, host: &str, dest: Option<&str>| {
        check_callback(&head(path, host, dest), 8020).unwrap_err()
    };
    for host in [
        "evil.test:8020",
        "127.0.0.1:8021",
        "127.0.0.1",
        "[::1]:8020",
        "127.0.0.2:8020",
    ] {
        assert_eq!(
            bad("/?id=a", host, None),
            Refusal::Bad("wrong Host"),
            "{host}"
        );
    }
    for dest in ["image", "iframe", "script", "empty", ""] {
        assert_eq!(
            bad("/?id=a", "127.0.0.1:8020", Some(dest)),
            Refusal::Bad("not a top-level navigation"),
            "{dest}"
        );
    }
    let long = format!("/?id={}", "a".repeat(MAX_ID_LEN + 1));
    for path in ["/?id=", "/?id=a%2Fb", "/?id=a+b", "/?id=a/b", long.as_str()] {
        assert_eq!(
            bad(path, "127.0.0.1:8020", None),
            Refusal::Bad("malformed id"),
            "{path}"
        );
    }
    assert_eq!(bad("/", "127.0.0.1:8020", None), Refusal::Bad("no id"));
    assert_eq!(
        bad("/?id=a&id=b", "127.0.0.1:8020", None),
        Refusal::Bad("several ids")
    );
    assert_eq!(
        bad("/favicon.ico", "127.0.0.1:8020", None),
        Refusal::NotFound
    );
    let post = b"POST /?id=a HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n";
    assert_eq!(
        check_callback(post, 8020).unwrap_err(),
        Refusal::Bad("not a GET")
    );
    let twice = b"GET /?id=a HTTP/1.1\r\nHost: 127.0.0.1:8020\r\nHost: evil.test\r\n\r\n";
    assert_eq!(
        check_callback(twice, 8020).unwrap_err(),
        Refusal::Bad("several Host headers")
    );
    assert!(valid_id(&"a".repeat(MAX_ID_LEN)));
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut seed = 0xdead_beef_cafe_f00du64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let base = head("/?id=abc", "127.0.0.1:8020", Some("document"));
    for _ in 0..20_000 {
        let mut buf = base.clone();
        for _ in 0..(next() % 6) {
            let at = (next() as usize) % buf.len();
            buf[at] = (next() >> 8) as u8;
        }
        buf.truncate((next() as usize) % (buf.len() + 1));
        let _ = check_callback(&buf, 8020);
    }
}

#[tokio::test]
async fn the_start_url_carries_an_encoded_realm() {
    let gw = Gateway::start(Script::default()).await;
    let config = gw.config(Auth::Saml {
        callback_port: 8020,
        paste: false,
    });
    let ep = Endpoint::new(&config).unwrap();
    assert_eq!(
        start_url(&ep, Some("a&b")),
        format!(
            "https://gw.example.test:{}/remote/saml/start?redirect=1&realm=a%26b",
            gw.addr.port()
        )
    );
}

/// Runs a browser login against the fixture with a `connect` timeout; `browser` acts
/// once it sees the event.
async fn browser_login<F, Fut>(
    gw: &Gateway,
    port: u16,
    connect: Duration,
    browser: F,
) -> Result<Login, VpnError>
where
    F: FnOnce(String) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let config = gw.config(Auth::Saml {
        callback_port: port,
        paste: false,
    });
    let endpoint = Endpoint::new(&config).unwrap();
    let (ctx, mut events, _cancel) = context_with(None, connect);
    let opened = tokio::spawn(async move {
        loop {
            match events.recv().await {
                Some(SessionEvent::OpenBrowser { url }) => return browser(url).await,
                Some(_) => {}
                None => return,
            }
        }
    });
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.with_margin(Duration::from_secs(1)),
    };
    let result = portal.login().await;
    drop(portal);
    drop(ctx);
    let _ = opened.await;
    result
}

#[tokio::test]
async fn a_browser_login_after_the_connect_timeout_still_connects() {
    // Real time: the browser answers after 3 s, past the 2 s connect timeout.
    let connect = Duration::from_secs(2);
    let gw = Gateway::start(Script::default()).await;
    let port = free_port();
    let started = std::time::Instant::now();
    let login = browser_login(&gw, port, connect, move |url| async move {
        assert!(url.ends_with("/remote/saml/start?redirect=1"), "{url}");
        tokio::time::sleep(Duration::from_secs(3)).await;
        let host = format!("127.0.0.1:{port}");
        assert_eq!(
            browser_callback(port, "/?id=saml-id_0123.~", &host, Some("document")).await,
            Some(200)
        );
    })
    .await
    .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(3));
    assert!(login.one_time_used && !login.injected);
    assert_eq!(gw.counters().logins, 1);
}

#[tokio::test]
async fn refused_callbacks_leave_the_listener_open_for_the_genuine_one() {
    let gw = Gateway::start(Script::default()).await;
    let port = free_port();
    let login = browser_login(&gw, port, CONNECT_TIMEOUT, move |_| async move {
        let host = format!("127.0.0.1:{port}");
        let call = |path: &'static str, host: String, dest: Option<&'static str>| async move {
            browser_callback(port, path, &host, dest).await
        };
        assert_eq!(
            call("/?id=forged-id", host.clone(), Some("document")).await,
            Some(403)
        );
        assert_eq!(
            call("/?id=saml-id_0123.~", "evil.test".into(), None).await,
            Some(400)
        );
        assert_eq!(
            call("/?id=saml-id_0123.~", host.clone(), Some("image")).await,
            Some(400)
        );
        assert_eq!(call("/favicon.ico", host.clone(), None).await, Some(404));
        assert_eq!(
            call("/?id=saml-id_0123.~", host, Some("document")).await,
            Some(200)
        );
    })
    .await
    .unwrap();
    assert!(login.one_time_used);
    let c = gw.counters();
    // Only well-formed ids from a valid request reach the gateway.
    assert_eq!((c.saml_auth_ids, c.logins), (2, 1));
}

#[tokio::test]
async fn a_busy_callback_port_is_retryable_and_opens_no_browser() {
    let gw = Gateway::start(Script::default()).await;
    let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = busy.local_addr().unwrap().port();
    let config = gw.config(Auth::Saml {
        callback_port: port,
        paste: false,
    });
    let endpoint = Endpoint::new(&config).unwrap();
    let (ctx, mut events, _cancel) = context(None);
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.clone(),
    };
    let err = portal.login().await.unwrap_err();
    assert!(matches!(err, VpnError::Handshake(_)), "{err}");
    assert!(drain(&mut events).is_empty());
}

async fn paste_login(
    gw: &Gateway,
    answer: Option<&str>,
) -> (
    Result<Login, VpnError>,
    Vec<PromptRequest>,
    Vec<SessionEvent>,
) {
    let config = gw.config(Auth::Saml {
        callback_port: 8020,
        paste: true,
    });
    let endpoint = Endpoint::new(&config).unwrap();
    let answers = Scripted::new(&[answer], Duration::ZERO);
    let (ctx, mut events, _cancel) = context(Some(answers.clone() as Arc<dyn Prompter>));
    let portal = Portal {
        endpoint: &endpoint,
        config: &config,
        ctx: &ctx,
        deadline: ctx.deadline.clone(),
    };
    let result = portal.login().await;
    (result, answers.asked(), drain(&mut events))
}

#[tokio::test]
async fn a_pasted_id_logs_in() {
    let gw = Gateway::start(Script::default()).await;
    let (result, asked, events) = paste_login(&gw, Some(" saml-id_0123.~\n")).await;
    assert!(result.unwrap().one_time_used);
    assert_eq!(
        asked,
        vec![PromptRequest::Secret {
            label: "SAML id".into()
        }]
    );
    assert!(matches!(
        events.as_slice(),
        [SessionEvent::OpenBrowser { .. }]
    ));
}

#[tokio::test]
async fn a_wrong_or_malformed_pasted_id_is_rejected() {
    let gw = Gateway::start(Script::default()).await;
    for answer in ["forged-id", "not an id", ""] {
        let (result, _, _) = paste_login(&gw, Some(answer)).await;
        let err = result.unwrap_err();
        assert!(matches!(err, VpnError::Rejected(_)), "{answer:?}: {err}");
        assert!(answer.is_empty() || !err.to_string().contains(answer));
    }
    assert_eq!(gw.counters().saml_auth_ids, 1);
    let (result, _, _) = paste_login(&gw, None).await;
    assert!(matches!(result, Err(VpnError::Cancelled)));
}
