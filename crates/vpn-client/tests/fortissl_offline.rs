//! A Fortinet SSL VPN session against the in-repo fixture gateway, end to end through
//! `VpnClient`: password and token login, push and browser notifications, PPP
//! negotiation, TCP/UDP over the session and clean teardown.
//!
//! The fixture shares this client's reading of an unpublished protocol, so passing
//! proves the client's own plumbing, not interop with a real FortiGate.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;
use vpn_client::{
    ConnectConfig, ConnectOptions, Error, FortiSslAuth, OtpMode, PromptAnswer, PromptRequest,
    Prompter, SessionEvent, SessionState, TunnelConfig, VpnClient, prompt_channel,
};
use vpn_core::VpnError;
use vpn_fortissl::testing::{
    ASSIGNED, Gateway, INNER_PEER, PppScript, SERVER_NAME, Script, SecondFactor, browser_callback,
};
use vpn_netstack::{NetStack, NetStackConfig};

#[path = "support/audit.rs"]
mod support;

use support::audit;

/// Upper bound for every test.
const LIMIT: Duration = Duration::from_secs(30);
const CODE: &str = "246810";
const ECHO_PORT: u16 = 7;

/// Runs a network stack at the fixture's inner peer address that echoes every TCP
/// stream accepted on [`ECHO_PORT`]. Returns once the listener is up.
async fn spawn_echo_peer(gw: &Gateway) {
    let packets = gw.inner_packets().expect("inner packets are taken once");
    let config = TunnelConfig {
        addresses: vec![format!("{INNER_PEER}/32").parse().expect("valid network")],
        dns: Vec::new(),
        mtu: 1354,
        routes: Vec::new(),
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let stack = NetStack::spawn(NetStackConfig::from_tunnel(&config), packets)
            .expect("spawn peer stack");
        let mut listener = stack.tcp_listen(ECHO_PORT).await.expect("listen");
        let _ = ready_tx.send(());
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    ready_rx.await.expect("peer listener starts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_login_tcp_echo_and_clean_disconnect() {
    timeout(LIMIT, async {
        let gw = Gateway::start(Script {
            second_factor: SecondFactor::Token { code: CODE.into() },
            ppp: PppScript {
                forward_inner: true,
                ..PppScript::default()
            },
            ..Script::default()
        })
        .await;
        spawn_echo_peer(&gw).await;

        let (prompter, mut answers) = prompt_channel(4);
        tokio::spawn(async move {
            while let Some(pending) = answers.requests.recv().await {
                assert!(matches!(pending.request, PromptRequest::Otp { .. }));
                answers.answer(pending.id, PromptAnswer::Text(String::from(CODE).into()));
            }
        });
        let mut options = ConnectOptions::default();
        options.session.prompter = Some(Arc::new(prompter) as Arc<dyn Prompter>);
        let shutdown_timeout = options.session.shutdown_timeout;

        let client = VpnClient::new();
        let config = ConnectConfig::FortiSsl(gw.config(gw.password_auth(OtpMode::None)));
        let debug = format!("{config:?}");
        assert!(!debug.contains(&Script::default().password), "{debug}");
        audit(&format!("endpoint/{}", gw.addr));
        audit("session-begin");
        let mut session = client.connect(config, options).await.expect("connect");
        // The original entry point retains the session's single event receiver.
        let _events = session.take_events().expect("internal event receiver");
        assert!(session.take_events().is_none());

        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let stream = session
            .tcp_connect((INNER_PEER, ECHO_PORT).into())
            .await
            .expect("tcp connect");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write = async {
            writer.write_all(&data).await.expect("write");
            writer
        };
        let read = async {
            let mut echoed = vec![0u8; data.len()];
            reader.read_exact(&mut echoed).await.expect("read echo");
            echoed
        };
        let (writer, echoed) = tokio::join!(write, read);
        assert!(echoed == data, "the echo differs from what was sent");
        drop((reader, writer));

        let started = Instant::now();
        session.disconnect().await.expect("disconnect");
        audit("session-end");
        assert!(started.elapsed() < shutdown_timeout);
        // The Terminate-Request is best effort: the client waits for the Ack only briefly,
        // so on a loaded host the gateway may read the request after disconnect returns.
        let until = Instant::now() + Duration::from_secs(5);
        while gw.counters().lcp_terminates == 0 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let counters = gw.counters();
        assert_eq!(counters.tunnels, 1);
        assert_eq!(counters.lcp_terminates, 1);
        assert_eq!((counters.logins, counters.logouts), (1, 1));
        assert_eq!(gw.live_sessions(), 0);
    })
    .await
    .expect("test finishes in time");
}

#[tokio::test]
async fn browser_event_drives_saml_before_connect_returns_then_ppp_carries_udp() {
    timeout(LIMIT, async {
        let script = Script {
            realm: Some("lab & test".into()),
            ..Script::default()
        };
        let callback = format!("/?id={}", script.saml_id);
        let gw = Gateway::start(script).await;
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = ConnectConfig::FortiSsl(gw.config(FortiSslAuth::Saml {
            callback_port: port,
            paste: false,
        }));
        let client = VpnClient::new();
        let (tx, mut events) = mpsc::channel(16);
        let login = client.connect_with_events(config, ConnectOptions::default(), tx);
        // No real browser or gateway. The fixture acts only on the login event.
        let browser = async {
            let Some(SessionEvent::OpenBrowser { url }) = events.recv().await else {
                panic!("browser event expected before login");
            };
            assert_eq!(
                url,
                format!(
                    "https://{SERVER_NAME}:{}/remote/saml/start?redirect=1&realm=lab%20%26%20test",
                    gw.addr.port()
                )
            );
            assert!(client.sessions().is_empty());
            let host = format!("127.0.0.1:{port}");
            assert_eq!(
                browser_callback(port, &callback, &host, Some("document")).await,
                Some(200)
            );
        };
        let (connected, ()) = tokio::join!(login, browser);
        let mut session = connected.expect("SAML login and PPP connect");
        assert!(session.take_events().is_none());
        assert_eq!(session.state(), SessionState::Connected);

        // The fixture reverses the two IP addresses, keeping the ports unchanged.
        let socket = session.udp_bind((ASSIGNED, 16001).into()).unwrap();
        let peer = (INNER_PEER, 16001).into();
        let payload = b"through the SAML session";
        socket.send_to(payload, peer).await.unwrap();
        let mut buf = [0; 64];
        let (n, source) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(source, peer);
        assert_eq!(&buf[..n], payload);
        drop(socket);
        session.disconnect().await.unwrap();

        let mut states = Vec::new();
        while let Some(event) = events.recv().await {
            if let SessionEvent::StateChanged(state) = event {
                states.push(state);
            }
        }
        assert_eq!(
            states,
            [
                SessionState::Connected,
                SessionState::Disconnecting,
                SessionState::Disconnected
            ]
        );
        let c = gw.counters();
        assert_eq!((c.saml_auth_ids, c.login_posts, c.tunnels), (1, 0, 1));
        assert_eq!((c.logins, c.logouts, c.ipv4_packets), (1, 1, 1));
        assert_eq!(gw.live_sessions(), 0);
        assert!(client.sessions().is_empty());
    })
    .await
    .expect("browser login, data and event stream finish in time");
}

#[tokio::test]
async fn cancelling_an_interactive_login_ends_the_prompt_and_event_stream() {
    timeout(LIMIT, async {
        let gw = Gateway::start(Script::default()).await;
        let config = ConnectConfig::FortiSsl(gw.config(FortiSslAuth::Saml {
            callback_port: 8020,
            paste: true,
        }));
        let client = VpnClient::new();
        let (tx, mut events) = mpsc::channel(8);
        let (prompter, mut prompts) = prompt_channel(1);
        let mut options = ConnectOptions::default();
        options.session.prompter = Some(Arc::new(prompter));
        let cancel = options.session.cancel.clone();
        let login = client.connect_with_events(config, options, tx);
        let app = async {
            assert!(matches!(
                events.recv().await,
                Some(SessionEvent::OpenBrowser { .. })
            ));
            let pending = prompts.requests.recv().await.unwrap();
            assert!(matches!(pending.request, PromptRequest::Secret { .. }));
            assert!(prompts.is_open(pending.id));
            cancel.cancel();
            pending.id
        };
        let (result, prompt_id) = tokio::join!(login, app);
        assert!(matches!(result, Err(Error::Vpn(VpnError::Cancelled))));
        assert!(!prompts.is_open(prompt_id));
        assert_eq!(
            events.recv().await,
            Some(SessionEvent::StateChanged(SessionState::Disconnected))
        );
        assert_eq!(events.recv().await, None);
        assert_eq!(gw.counters().saml_auth_ids, 0);
        assert!(client.sessions().is_empty());
    })
    .await
    .expect("cancelled login releases the event sender");
}

#[tokio::test]
async fn denied_push_reports_the_pending_request_then_failure_once() {
    timeout(LIMIT, async {
        let gw = Gateway::start(Script {
            second_factor: SecondFactor::Push {
                approve: false,
                delay: Duration::ZERO,
            },
            ..Script::default()
        })
        .await;
        let client = VpnClient::new();
        let config = ConnectConfig::FortiSsl(gw.config(gw.password_auth(OtpMode::None)));
        let (tx, mut events) = mpsc::channel(8);
        let result = client
            .connect_with_events(config, ConnectOptions::default(), tx)
            .await;
        assert!(matches!(result, Err(Error::Vpn(VpnError::Rejected(_)))));
        assert!(matches!(
            events.recv().await,
            Some(SessionEvent::PushPending { .. })
        ));
        assert_eq!(
            events.recv().await,
            Some(SessionEvent::StateChanged(SessionState::Failed))
        );
        assert_eq!(events.recv().await, None);
        let c = gw.counters();
        assert_eq!((c.login_posts, c.logins, c.tunnels), (2, 0, 0));
        assert!(client.sessions().is_empty());
    })
    .await
    .expect("refused push closes the event stream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_appended_code_without_a_prompter_fails_before_any_login() {
    timeout(LIMIT, async {
        let gw = Gateway::start(Script {
            second_factor: SecondFactor::Appended { code: CODE.into() },
            ..Script::default()
        })
        .await;
        let client = VpnClient::new();
        let config = ConnectConfig::FortiSsl(gw.config(gw.password_auth(OtpMode::Append)));
        let err = client
            .connect(config, ConnectOptions::default())
            .await
            .err()
            .expect("refused");
        assert!(matches!(err, Error::Vpn(VpnError::Config(_))), "{err}");
        assert_eq!(gw.counters().login_posts, 0);
    })
    .await
    .expect("test finishes in time");
}

#[test]
fn the_registry_lists_fortinet_ssl_vpn() {
    assert!(
        vpn_client::protocols()
            .iter()
            .any(|c| c.protocol == vpn_core::ProtocolKind::FortiSsl)
    );
}

#[path = "fortissl_offline/recovery.rs"]
mod recovery;
