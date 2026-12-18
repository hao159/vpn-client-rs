use std::future::{pending, ready};
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{Notify, Semaphore};
use vpn_client::{FortiSslCookie, ReconnectPolicy, Session};
use vpn_fortissl::testing::DEFAULT_XML;

use super::*;

const APP_PORT: u16 = 15971;

fn options() -> ConnectOptions {
    ConnectOptions {
        session: vpn_core::SessionOptions {
            connect_timeout: Duration::from_secs(4),
            reconnect: ReconnectPolicy {
                max_attempts: 3,
                initial_backoff: Duration::from_millis(20),
                max_backoff: Duration::from_millis(50),
            },
            ..Default::default()
        },
    }
}

async fn state(session: &Session, expected: SessionState) {
    let mut states = session.watch_state();
    timeout(Duration::from_secs(8), states.wait_for(|s| *s == expected))
        .await
        .expect("session reaches requested state")
        .unwrap();
}

fn assert_no_login_or_logout(gw: &Gateway) {
    let c = gw.counters();
    assert_eq!((c.login_posts, c.saml_auth_ids, c.logouts), (0, 0, 0));
}

#[tokio::test]
async fn abrupt_tls_loss_rebinds_same_session_with_fresh_cookie_and_fences_old_sockets() {
    timeout(LIMIT, async {
        let gw = Arc::new(Gateway::start(Script::default()).await);
        let config = gw.config(FortiSslAuth::Cookie(gw.issue_cookie()));
        let calls = Arc::new(AtomicUsize::new(0));
        let requested = Arc::new(Notify::new());
        let authorize = Arc::new(Semaphore::new(0));
        let client = VpnClient::new();
        let mut session = client
            .connect_fortissl_rebinding(config, options(), {
                let (gw, calls, requested, authorize) = (
                    gw.clone(),
                    calls.clone(),
                    requested.clone(),
                    authorize.clone(),
                );
                move || {
                    let (gw, calls, requested, authorize) = (
                        gw.clone(),
                        calls.clone(),
                        requested.clone(),
                        authorize.clone(),
                    );
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        requested.notify_one();
                        let _permit = authorize.acquire().await.unwrap();
                        Some(gw.issue_cookie())
                    }
                }
            })
            .await
            .unwrap();
        let old_id = session.id();
        let mut events = session.take_events().unwrap();
        let peer = (INNER_PEER, APP_PORT).into();
        let bind = (ASSIGNED, APP_PORT).into();
        let socket = session.udp_bind(bind).unwrap();
        let mut echo = [0; 64];
        socket.send_to(b"former generation", peer).await.unwrap();
        let (n, source) = socket.recv_from(&mut echo).await.unwrap();
        assert_eq!(source, peer);
        assert_eq!(&echo[..n], b"former generation");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        gw.lose_transport();
        requested.notified().await;
        assert!(socket.send_to(b"never sent", peer).await.is_err());
        assert!(
            session.udp_bind(bind).is_err(),
            "no sockets during recovery"
        );
        assert_eq!(gw.counters().tunnels, 1);
        authorize.add_permits(1);
        state(&session, SessionState::Connected).await;
        assert_eq!(session.id(), old_id);
        assert_eq!(client.sessions(), [old_id]);
        let socket = session.udp_bind(bind).unwrap();
        socket.send_to(b"fresh generation", peer).await.unwrap();
        let (n, _) = socket.recv_from(&mut echo).await.unwrap();
        assert_eq!(&echo[..n], b"fresh generation");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut saw_reconnect = false;
        while let Ok(event) = events.try_recv() {
            saw_reconnect |= matches!(
                event,
                SessionEvent::StateChanged(SessionState::Reconnecting { .. })
            );
        }
        assert!(saw_reconnect);
        let counts = gw.counters();
        assert_eq!(
            (counts.xml_fetches, counts.tunnels, counts.ipv4_packets),
            (2, 2, 2)
        );
        drop(socket);
        session.disconnect().await.unwrap();
        assert_no_login_or_logout(&gw);
        assert_eq!(
            gw.live_sessions(),
            2,
            "caller-owned cookies were not logged out"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_injected_tls_record_rebinds_with_a_fresh_cookie_instead_of_failing() {
    timeout(LIMIT, async {
        let gw = Arc::new(Gateway::start(Script::default()).await);
        let config = gw.config(FortiSslAuth::Cookie(gw.issue_cookie()));
        let calls = Arc::new(AtomicUsize::new(0));
        let client = VpnClient::new();
        let session = client
            .connect_fortissl_rebinding(config, options(), {
                let (gw, calls) = (gw.clone(), calls.clone());
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    ready(Some(gw.issue_cookie()))
                }
            })
            .await
            .unwrap();
        let old_id = session.id();
        gw.corrupt_tls_record();
        while gw.counters().tunnels < 2 {
            assert_ne!(*session.watch_state().borrow(), SessionState::Failed);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        state(&session, SessionState::Connected).await;
        assert_eq!(session.id(), old_id);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let peer = (INNER_PEER, APP_PORT).into();
        let socket = session.udp_bind((ASSIGNED, APP_PORT).into()).unwrap();
        socket
            .send_to(b"after the injected record", peer)
            .await
            .unwrap();
        let mut echo = [0; 64];
        let (n, _) = socket.recv_from(&mut echo).await.unwrap();
        assert_eq!(&echo[..n], b"after the injected record");
        drop(socket);
        session.disconnect().await.unwrap();
        assert_no_login_or_logout(&gw);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_injected_tls_record_before_the_tunnel_is_up_retries_the_attempt() {
    use vpn_fortissl::testing::TunnelPhase;
    timeout(LIMIT, async {
        for phase in [TunnelPhase::Upgrade, TunnelPhase::Negotiation] {
            let gw = Arc::new(Gateway::start(Script::default()).await);
            let config = gw.config(FortiSslAuth::Cookie(gw.issue_cookie()));
            let client = VpnClient::new();
            let session = client
                .connect_fortissl_rebinding(config, options(), {
                    let gw = gw.clone();
                    move || ready(Some(gw.issue_cookie()))
                })
                .await
                .unwrap();
            // The reconnect's first tunnel gets the record; its second must succeed.
            gw.corrupt_next_tunnel(phase);
            gw.lose_transport();
            while gw.counters().tunnels < 3 {
                assert_ne!(
                    *session.watch_state().borrow(),
                    SessionState::Failed,
                    "{phase:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            state(&session, SessionState::Connected).await;
            session.disconnect().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn replay_refused_missing_and_invalid_cookies_are_terminal_not_retried() {
    timeout(LIMIT, async {
        for case in ["replay", "refused", "decline", "invalid"] {
            let gw = Gateway::start(Script::default()).await;
            let original = gw.issue_cookie();
            let config = gw.config(FortiSslAuth::Cookie(original.clone()));
            let calls = Arc::new(AtomicUsize::new(0));
            let client = VpnClient::new();
            let session = client
                .connect_fortissl_rebinding(config, options(), {
                    let calls = calls.clone();
                    move || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        ready(match case {
                            "replay" => Some(original.clone()),
                            "refused" => Some(FortiSslCookie::from(
                                "unrecognized-local-fixture-cookie".to_owned(),
                            )),
                            "invalid" => {
                                Some(FortiSslCookie::from("invalid; newline\n".to_owned()))
                            }
                            _ => None,
                        })
                    }
                })
                .await
                .unwrap();
            gw.lose_transport();
            state(&session, SessionState::Failed).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{case}");
            assert_eq!(
                gw.counters().xml_fetches,
                if case == "refused" { 2 } else { 1 },
                "{case}"
            );
            assert_eq!(gw.counters().tunnels, 1, "{case}");
            session.disconnect().await.unwrap();
            assert_no_login_or_logout(&gw);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_cert_and_negotiated_routes_are_fenced_during_recovery() {
    timeout(LIMIT, async {
        for certificate in [true, false] {
            let gw = Arc::new(Gateway::start(Script::default()).await);
            let config = gw.config(FortiSslAuth::Cookie(gw.issue_cookie()));
            let calls = Arc::new(AtomicUsize::new(0));
            let client = VpnClient::new();
            let session = client
                .connect_fortissl_rebinding(config, options(), {
                    let (gw, calls) = (gw.clone(), calls.clone());
                    move || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        ready(Some(gw.issue_cookie()))
                    }
                })
                .await
                .unwrap();
            if certificate {
                gw.change_ca();
            } else {
                gw.change_tunnel_config(DEFAULT_XML.replace("255.255.0.0", "255.255.255.0"));
            }
            gw.lose_transport();
            state(&session, SessionState::Failed).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(gw.counters().tunnels, if certificate { 1 } else { 2 });
            if certificate {
                assert_eq!(
                    gw.counters().xml_fetches,
                    1,
                    "no credential sent to changed CA"
                );
            }
            assert!(session.udp_bind((ASSIGNED, APP_PORT).into()).is_err());
            session.disconnect().await.unwrap();
            assert_no_login_or_logout(&gw);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_gateway_closes_and_expiry_do_not_call_provider() {
    timeout(LIMIT, async {
        for case in ["ppp", "tls", "auth-timeout", "idle-timeout"] {
            let mut script = Script::default();
            if case.ends_with("timeout") {
                let old = if case == "auth-timeout" {
                    "18000"
                } else {
                    "3600"
                };
                script.xml = script.xml.replace(old, "1");
            }
            let gw = Gateway::start(script).await;
            let config = gw.config(FortiSslAuth::Cookie(gw.issue_cookie()));
            let calls = Arc::new(AtomicUsize::new(0));
            let client = VpnClient::new();
            let session = client
                .connect_fortissl_rebinding(config, options(), {
                    let calls = calls.clone();
                    move || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        ready(None)
                    }
                })
                .await
                .unwrap();
            if case == "ppp" {
                gw.terminate_tunnel();
            }
            if case == "tls" {
                gw.close_tls();
            }
            state(&session, SessionState::Failed).await;
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{case}");
            assert_eq!(gw.counters().tunnels, 1, "{case}");
            session.disconnect().await.unwrap();
            assert_no_login_or_logout(&gw);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn managed_recovery_refuses_interactive_profiles_and_cancels_a_waiting_provider() {
    timeout(LIMIT, async {
        let gw = Gateway::start(Script::default()).await;
        let client = VpnClient::new();
        for auth in [
            gw.password_auth(OtpMode::Append),
            FortiSslAuth::Saml {
                callback_port: 8020,
                paste: true,
            },
        ] {
            let result = client
                .connect_fortissl_rebinding(gw.config(auth), options(), || ready(None))
                .await;
            assert!(matches!(result, Err(Error::Vpn(VpnError::Config(_)))));
        }
        assert_no_login_or_logout(&gw);
        assert_eq!(gw.counters().xml_fetches, 0);
        let requested = Arc::new(Notify::new());
        let config = gw.config(FortiSslAuth::Cookie(gw.issue_cookie()));
        let session = client
            .connect_fortissl_rebinding(config, options(), {
                let requested = requested.clone();
                move || {
                    requested.notify_one();
                    pending()
                }
            })
            .await
            .unwrap();
        let mut states = session.watch_state();
        gw.lose_transport();
        requested.notified().await;
        session.disconnect().await.unwrap();
        states
            .wait_for(|s| *s == SessionState::Disconnected)
            .await
            .unwrap();
        assert_eq!(gw.counters().xml_fetches, 1);
        assert_no_login_or_logout(&gw);
    })
    .await
    .unwrap();
}
