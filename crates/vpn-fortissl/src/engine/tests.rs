use std::net::Ipv4Addr;
use std::sync::Arc;

use bytes::Bytes;
use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vpn_core::{OtpMode, Prompter, TunnelConfig};

use super::*;
use crate::config::Auth;
use crate::test_support::{Scripted, context, drain};
use crate::testing::{
    ASSIGNED, DNS, DNS_OUTSIDE, DNS2, Gateway, INNER_PEER, LCP_OPT_AUTH, PppScript, Script,
    SecondFactor, UNKNOWN_PROTOCOL, udp_probe,
};

const SHUTDOWN: Duration = Duration::from_secs(5);

struct Connected {
    tunnel: EstablishedTunnel,
    events: mpsc::Receiver<SessionEvent>,
    cancel: CancellationToken,
}

async fn try_connect(
    gw: &Gateway,
    auth: Auth,
    prompter: Option<Arc<dyn Prompter>>,
    idle: Duration,
) -> (
    vpn_core::Result<EstablishedTunnel>,
    mpsc::Receiver<SessionEvent>,
    CancellationToken,
) {
    let mut config = gw.config(auth);
    config.idle = idle;
    let engine = FortiSslEngine::new(config)
        .unwrap()
        .with_shutdown_timeout(SHUTDOWN);
    let (ctx, events, cancel) = context(prompter);
    (engine.connect(ctx).await, events, cancel)
}

async fn connect(gw: &Gateway) -> Connected {
    let (r, events, cancel) = try_connect(
        gw,
        gw.password_auth(OtpMode::None),
        None,
        Duration::from_secs(30),
    )
    .await;
    Connected {
        tunnel: r.unwrap(),
        events,
        cancel,
    }
}

/// Polls `cond` until it holds, for at most `limit` of tokio time.
async fn eventually(limit: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}

fn udp(src: Ipv4Addr, dst: Ipv4Addr) -> Bytes {
    let mut p = udp_probe();
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    Bytes::from(p)
}

#[test]
fn static_capabilities_are_userspace_ipv4_interactive() {
    let caps = FortiSslEngine::static_capabilities();
    assert_eq!(caps.protocol, ProtocolKind::FortiSsl);
    assert_eq!(caps.modes, vec![OperatingMode::Userspace]);
    assert!(caps.ipv4 && !caps.ipv6 && caps.interactive_auth);
}

#[tokio::test]
async fn connects_carries_ipv4_and_disconnects_cleanly() {
    let gw = Gateway::start(Script::default()).await;
    let mut c = connect(&gw).await;
    let net = |s: &str| s.parse::<IpNet>().unwrap();
    assert_eq!(
        c.tunnel.config,
        TunnelConfig {
            addresses: vec![net("10.212.134.200/32")],
            dns: vec![DNS.into(), DNS_OUTSIDE.into(), DNS2.into()],
            mtu: 1354,
            routes: vec![net("10.0.0.0/16"), net("172.16.9.9/32")],
        }
    );
    let events = drain(&mut c.events);
    let warnings = events
        .iter()
        .filter(|e| matches!(e, SessionEvent::Warning(w) if w.contains("exclude")))
        .count();
    assert_eq!(warnings, 1);
    assert!(events.contains(&SessionEvent::HandshakeCompleted));
    let counters = gw.counters();
    assert_eq!(counters.client_lcp_options, vec![1, 5]);
    assert_eq!(counters.client_mru, Some(1354));
    assert_eq!(counters.tunnels, 1);

    // The fixture reflects the packet with source and destination swapped.
    let out = udp(ASSIGNED, INNER_PEER);
    c.tunnel.packets.tx.send(out.clone()).await.unwrap();
    let back = tokio::time::timeout(Duration::from_secs(5), c.tunnel.packets.rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, udp(INNER_PEER, ASSIGNED));
    // A packet outside the routes never enters the tunnel.
    c.tunnel
        .packets
        .tx
        .send(udp(ASSIGNED, Ipv4Addr::new(192, 168, 0, 1)))
        .await
        .unwrap();

    let started = Instant::now();
    c.cancel.cancel();
    tokio::time::timeout(SHUTDOWN, c.tunnel.driver)
        .await
        .expect("driver stops within the shutdown timeout")
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < SHUTDOWN);
    let counters = gw.counters();
    assert_eq!(counters.ipv4_packets, 1);
    assert_eq!(
        (counters.lcp_terminates, counters.logins, counters.logouts),
        (1, 1, 1)
    );
}

#[tokio::test]
async fn an_otp_login_connects_and_a_retry_prompts_again() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Token {
            code: "246810".into(),
        },
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[Some("246810"), Some("246810")], Duration::ZERO);
    for round in 1..=2 {
        let (r, _events, cancel) = try_connect(
            &gw,
            gw.password_auth(OtpMode::None),
            Some(answers.clone() as Arc<dyn Prompter>),
            Duration::from_secs(30),
        )
        .await;
        let tunnel = r.unwrap();
        assert_eq!(answers.asked().len(), round);
        cancel.cancel();
        tunnel.driver.await.unwrap().unwrap();
    }
    assert_eq!(gw.counters().logouts, 2);
}

#[tokio::test]
async fn the_gateway_authentication_option_is_refused() {
    let gw = Gateway::start(Script {
        ppp: PppScript {
            extra_lcp_options: vec![(LCP_OPT_AUTH, vec![0xc0, 0x23])],
            ..PppScript::default()
        },
        ..Script::default()
    })
    .await;
    let c = connect(&gw).await;
    assert_eq!(gw.counters().rejected_lcp_options, vec![LCP_OPT_AUTH]);
    c.cancel.cancel();
    c.tunnel.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_naked_mru_is_used() {
    let gw = Gateway::start(Script {
        ppp: PppScript {
            mru: 1500,
            nak_mru: Some(1400),
            ..PppScript::default()
        },
        ..Script::default()
    })
    .await;
    let c = connect(&gw).await;
    assert_eq!(gw.counters().client_mru, Some(1400));
    assert_eq!(c.tunnel.config.mtu, 1400);
    c.cancel.cancel();
    c.tunnel.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn unknown_protocols_and_oversized_frames_do_not_break_the_tunnel() {
    let gw = Gateway::start(Script {
        ppp: PppScript {
            send_unknown_protocol: true,
            send_oversized_frame: true,
            ..PppScript::default()
        },
        ..Script::default()
    })
    .await;
    let mut c = connect(&gw).await;
    // The packet after the oversized frame arrives: the stream stayed in sync.
    let probe = tokio::time::timeout(Duration::from_secs(5), c.tunnel.packets.rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(probe, udp(INNER_PEER, ASSIGNED));
    assert!(
        eventually(Duration::from_secs(5), || gw.counters().protocol_rejects
            == [UNKNOWN_PROTOCOL])
        .await
    );
    let dropped = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionEvent::PacketsDropped {
                direction: vpn_core::Direction::Inbound,
                count,
            }) = c.events.recv().await
            {
                return count;
            }
        }
    })
    .await
    .unwrap();
    assert!(dropped >= 1);
    c.cancel.cancel();
    c.tunnel.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_failed_upgrade_still_logs_out() {
    let gw = Gateway::start(Script {
        tunnel_refusal: Some(503),
        ..Script::default()
    })
    .await;
    let (r, _events, _cancel) = try_connect(
        &gw,
        gw.password_auth(OtpMode::None),
        None,
        Duration::from_secs(30),
    )
    .await;
    let err = r.err().unwrap();
    assert!(matches!(err, VpnError::Handshake(_)), "{err}");
    assert!(eventually(Duration::from_secs(5), || gw.counters().logouts == 1).await);
    let c = gw.counters();
    assert_eq!(c.logins, c.logouts);
    assert_eq!(gw.live_sessions(), 0);
}

#[tokio::test]
async fn a_refused_upgrade_after_a_code_is_rejected() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Token { code: "1".into() },
        tunnel_refusal: Some(503),
        ..Script::default()
    })
    .await;
    let answers = Scripted::new(&[Some("1")], Duration::ZERO);
    let (r, _events, _cancel) = try_connect(
        &gw,
        gw.password_auth(OtpMode::None),
        Some(answers as Arc<dyn Prompter>),
        Duration::from_secs(30),
    )
    .await;
    assert!(matches!(r.err().unwrap(), VpnError::Rejected(_)));
}

#[tokio::test]
async fn an_injected_cookie_is_never_logged_out_by_a_failed_attempt() {
    let gw = Gateway::start(Script {
        tunnel_refusal: Some(503),
        ..Script::default()
    })
    .await;
    let cookie = gw.issue_cookie();
    let auth = Auth::Cookie(SecretString::from(cookie.expose_secret().to_owned()));
    let (r, _events, _cancel) = try_connect(&gw, auth, None, Duration::from_secs(30)).await;
    assert!(r.is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let c = gw.counters();
    assert_eq!((c.login_posts, c.logouts), (0, 0));
    assert_eq!(gw.live_sessions(), 1);
}

#[tokio::test]
async fn an_expired_cookie_at_the_upgrade_is_rejected() {
    let gw = Gateway::start(Script::default()).await;
    let cookie = gw.issue_cookie();
    let config = gw.config(Auth::Cookie(SecretString::from(
        cookie.expose_secret().to_owned(),
    )));
    let engine = FortiSslEngine::new(config).unwrap();
    let login = Login {
        cookie: SecretString::from("not-a-session".to_owned()),
        injected: true,
        one_time_used: false,
    };
    let mut link = Link::new(1354, ASSIGNED);
    let err = engine.upgrade(&login, &mut link).await.err().unwrap();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
    assert!(!err.to_string().contains("not-a-session"));
}

#[tokio::test]
async fn an_ipcp_address_other_than_the_configuration_is_refused() {
    let gw = Gateway::start(Script {
        ppp: PppScript {
            ipcp_address: Ipv4Addr::new(10, 212, 134, 99),
            ..PppScript::default()
        },
        ..Script::default()
    })
    .await;
    let (r, _events, _cancel) = try_connect(
        &gw,
        gw.password_auth(OtpMode::None),
        None,
        Duration::from_secs(30),
    )
    .await;
    assert!(matches!(r.err().unwrap(), VpnError::Rejected(_)));
    assert!(eventually(Duration::from_secs(5), || gw.counters().logouts == 1).await);
}

/// A tunnel whose PPP runs over an in-memory pipe to the fixture's peer, so paused time
/// stays deterministic.
struct Piped {
    driver: tokio::task::JoinHandle<vpn_core::Result<()>>,
    packets: vpn_core::NetstackPackets,
    events: mpsc::Receiver<SessionEvent>,
    cancel: CancellationToken,
}

#[derive(Default)]
struct Timeouts {
    idle_timeout: Option<Duration>,
    auth_timeout: Option<Duration>,
}

/// Negotiates PPP with `gw`'s peer and starts the driver. `guard` owns the logout.
async fn piped(gw: &Gateway, idle: Duration, timeouts: Timeouts, guard: SessionGuard) -> Piped {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    gw.spawn_ppp(server);
    let (ctx, events, cancel) = context(None);
    let mut link = Link::new(1354, ASSIGNED);
    crate::driver::write_frame(&mut client, &link.start(Instant::now()))
        .await
        .unwrap();
    let mut decoder = crate::frame::Decoder::new(1354 + PPP_OVERHEAD);
    negotiate(&mut client, &mut decoder, &mut link, &ctx.deadline)
        .await
        .unwrap();
    let (packets, engine_packets) = packet_channel(64);
    let driver = tokio::spawn(crate::driver::run(DriverParams {
        tls: client,
        decoder,
        link,
        packets: engine_packets,
        routes: vec!["10.0.0.0/16".parse().unwrap()],
        local: ASSIGNED.into(),
        mtu: 1354,
        idle,
        idle_timeout: timeouts.idle_timeout,
        auth_expires: timeouts.auth_timeout.map(|t| Instant::now() + t),
        managed: false,
        shutdown_timeout: SHUTDOWN,
        guard,
        events: ctx.events.clone(),
        cancel: ctx.cancel.clone(),
    }));
    Piped {
        driver,
        packets,
        events,
        cancel,
    }
}

/// A guard for a session the caller owns, which never logs out.
fn injected_guard(gw: &Gateway) -> SessionGuard {
    let endpoint = Endpoint::new(&gw.config(gw.password_auth(OtpMode::None))).unwrap();
    let login = Login {
        cookie: gw.issue_cookie(),
        injected: true,
        one_time_used: false,
    };
    SessionGuard::new(&endpoint, &login)
}

fn ppp_script(ppp: PppScript) -> Script {
    Script {
        ppp,
        ..Script::default()
    }
}

#[tokio::test(start_paused = true)]
async fn three_missed_echoes_lose_the_tunnel() {
    let gw = Gateway::start(ppp_script(PppScript {
        ignore_echo: true,
        ..PppScript::default()
    }))
    .await;
    let idle = Duration::from_secs(5);
    let t = piped(&gw, idle, Timeouts::default(), injected_guard(&gw)).await;
    let started = Instant::now();
    let err = t.driver.await.unwrap().unwrap_err();
    assert!(matches!(err, VpnError::TunnelLost(_)), "{err}");
    assert!(started.elapsed() >= idle * 3);
    assert_eq!(gw.counters().echo_requests, 3);
}

/// Inner packets of `n` bytes from the netstack until the driver stops taking them.
async fn flood(t: &mut Piped, n: usize) {
    let mut packet = vec![0u8; n];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    packet[12..16].copy_from_slice(&ASSIGNED.octets());
    packet[16..20].copy_from_slice(&INNER_PEER.octets());
    while tokio::time::timeout(
        Duration::from_secs(1),
        t.packets.tx.send(Bytes::from(packet.clone())),
    )
    .await
    .is_ok_and(|r| r.is_ok())
    {}
}

#[tokio::test(start_paused = true)]
async fn a_write_the_gateway_never_takes_loses_the_tunnel() {
    let gw = Gateway::start(ppp_script(PppScript {
        stop_reading_once_open: true,
        ..PppScript::default()
    }))
    .await;
    let idle = Duration::from_secs(5);
    let mut t = piped(&gw, idle, Timeouts::default(), injected_guard(&gw)).await;
    let started = Instant::now();
    flood(&mut t, 1000).await;
    let err = t.driver.await.unwrap().unwrap_err();
    assert!(matches!(err, VpnError::TunnelLost(_)), "{err}");
    // The liveness window, not the OS's TCP give-up time, bounds the stall.
    assert!(
        started.elapsed() <= idle * (crate::driver::MISSED_ECHOES + 2),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn cancellation_before_the_first_write_keeps_the_link_framed_for_termination() {
    // The fixture puts an extra frame in the same read as the final IPCP Ack.
    // Cancel before yielding to the newly spawned driver. Its buffered reply
    // must not be mistaken for a partially written frame.
    let gw = Gateway::start(ppp_script(PppScript {
        send_unknown_protocol: true,
        ..PppScript::default()
    }))
    .await;
    let t = piped(
        &gw,
        Duration::from_secs(30),
        Timeouts::default(),
        injected_guard(&gw),
    )
    .await;
    t.cancel.cancel();
    t.driver.await.unwrap().unwrap();
    let counters = gw.counters();
    assert!(counters.protocol_rejects.is_empty());
    assert_eq!(counters.lcp_terminates, 1);
}

#[tokio::test(start_paused = true)]
async fn cancelling_during_a_stalled_write_returns_promptly_and_logs_out() {
    let gw = Gateway::start(ppp_script(PppScript {
        stop_reading_once_open: true,
        ..PppScript::default()
    }))
    .await;
    let endpoint = Endpoint::new(&gw.config(gw.password_auth(OtpMode::None))).unwrap();
    let login = Login {
        cookie: gw.issue_cookie(),
        injected: false,
        one_time_used: false,
    };
    let mut t = piped(
        &gw,
        Duration::from_secs(30),
        Timeouts::default(),
        SessionGuard::new(&endpoint, &login),
    )
    .await;
    flood(&mut t, 1000).await;
    assert!(!t.driver.is_finished(), "the write is blocked");
    let started = Instant::now();
    t.cancel.cancel();
    t.driver.await.unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(eventually(Duration::from_secs(5), || gw.counters().logouts == 1).await);
}

#[tokio::test(start_paused = true)]
async fn answered_echoes_keep_a_silent_tunnel() {
    let gw = Gateway::start(Script::default()).await;
    let idle = Duration::from_secs(5);
    let t = piped(&gw, idle, Timeouts::default(), injected_guard(&gw)).await;
    tokio::time::sleep(idle * 10).await;
    assert!(!t.driver.is_finished());
    // Each echo is also a send, so no Discard-Request is due.
    let c = gw.counters();
    assert!(c.echo_requests >= 9 && c.discard_requests == 0, "{c:?}");
    t.cancel.cancel();
    t.driver.await.unwrap().unwrap();
    assert_eq!(gw.counters().lcp_terminates, 1);
}

#[tokio::test(start_paused = true)]
async fn a_receive_only_tunnel_sends_discard_keepalives_and_no_echoes() {
    let gw = Gateway::start(ppp_script(PppScript {
        forward_inner: true,
        ..PppScript::default()
    }))
    .await;
    let inner = gw.inner_packets().unwrap();
    let idle = Duration::from_secs(5);
    let mut t = piped(&gw, idle, Timeouts::default(), injected_guard(&gw)).await;
    for _ in 0..25 {
        inner.tx.send(udp(INNER_PEER, ASSIGNED)).await.unwrap();
        t.packets.rx.recv().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let c = gw.counters();
    assert_eq!(c.echo_requests, 0, "{c:?}");
    assert!(c.discard_requests >= 9, "{c:?}");
    t.cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_gateway_idle_timeout_ends_the_tunnel_with_an_event() {
    let gw = Gateway::start(Script::default()).await;
    let timeouts = Timeouts {
        idle_timeout: Some(Duration::from_secs(60)),
        ..Timeouts::default()
    };
    let mut t = piped(&gw, Duration::from_secs(30), timeouts, injected_guard(&gw)).await;
    let started = Instant::now();
    let err = t.driver.await.unwrap().unwrap_err();
    assert!(matches!(err, VpnError::TunnelLost(_)), "{err}");
    assert!(started.elapsed() >= Duration::from_secs(60));
    let events = drain(&mut t.events);
    assert!(events.contains(&SessionEvent::ConnectionExpired));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SessionEvent::Warning(w) if w.contains("idle-timeout")))
    );
}

#[tokio::test(start_paused = true)]
async fn inner_traffic_defers_the_idle_timeout_but_not_the_auth_timeout() {
    let gw = Gateway::start(Script::default()).await;
    let timeouts = Timeouts {
        idle_timeout: Some(Duration::from_secs(60)),
        auth_timeout: Some(Duration::from_secs(300)),
    };
    let mut t = piped(&gw, Duration::from_secs(30), timeouts, injected_guard(&gw)).await;
    let started = Instant::now();
    let mut traffic = tokio::time::interval(Duration::from_secs(20));
    let err = loop {
        tokio::select! {
            r = &mut t.driver => break r.unwrap().unwrap_err(),
            _ = traffic.tick() => {
                let _ = t.packets.tx.try_send(udp(ASSIGNED, INNER_PEER));
            }
            Some(_) = t.packets.rx.recv() => {}
        }
    };
    assert!(matches!(err, VpnError::TunnelLost(_)), "{err}");
    assert!(started.elapsed() >= Duration::from_secs(300));
    let events = drain(&mut t.events);
    assert!(events.contains(&SessionEvent::ConnectionExpired));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SessionEvent::Warning(w) if w.contains("auth-timeout")))
    );
}

#[tokio::test(start_paused = true)]
async fn disconnect_from_an_unreachable_gateway_fits_the_shutdown_timeout() {
    let gw = Gateway::start(ppp_script(PppScript {
        ignore_terminate: true,
        ..PppScript::default()
    }))
    .await;
    let endpoint = Endpoint::new(&gw.config(gw.password_auth(OtpMode::None))).unwrap();
    let login = Login {
        cookie: gw.issue_cookie(),
        injected: false,
        one_time_used: false,
    };
    let t = piped(
        &gw,
        Duration::from_secs(30),
        Timeouts::default(),
        SessionGuard::new(&endpoint, &login),
    )
    .await;
    gw.blackhole();
    let started = Instant::now();
    t.cancel.cancel();
    tokio::time::timeout(SHUTDOWN, t.driver)
        .await
        .expect("the driver returns before the session would abort it")
        .unwrap()
        .unwrap();
    // The terminate wait ran out and the logout had the rest of the budget.
    assert!(started.elapsed() >= crate::driver::TERMINATE_WAIT);
    assert!(started.elapsed() <= SHUTDOWN - crate::driver::LOGOUT_RESERVE);
    let counters = gw.counters();
    assert_eq!((counters.lcp_terminates, counters.logouts), (1, 0));
}

#[tokio::test]
async fn cancelling_during_the_push_wait_is_cancelled() {
    let gw = Gateway::start(Script {
        second_factor: SecondFactor::Push {
            approve: true,
            delay: Duration::from_secs(30),
        },
        ..Script::default()
    })
    .await;
    let engine = FortiSslEngine::new(gw.config(gw.password_auth(OtpMode::None))).unwrap();
    let (ctx, mut events, cancel) = context(None);
    let connect = tokio::spawn(async move { engine.connect(ctx).await.err() });
    loop {
        if let Some(SessionEvent::PushPending { .. }) = events.recv().await {
            break;
        }
    }
    cancel.cancel();
    assert!(matches!(connect.await.unwrap(), Some(VpnError::Cancelled)));
}

#[tokio::test]
async fn a_dropped_guard_logs_out_and_an_injected_one_does_not() {
    let gw = Gateway::start(Script::default()).await;
    let endpoint = Endpoint::new(&gw.config(gw.password_auth(OtpMode::None))).unwrap();
    let owned = Login {
        cookie: gw.issue_cookie(),
        injected: false,
        one_time_used: false,
    };
    let injected = Login {
        cookie: gw.issue_cookie(),
        injected: true,
        one_time_used: false,
    };
    drop(SessionGuard::new(&endpoint, &injected));
    drop(SessionGuard::new(&endpoint, &owned));
    assert!(eventually(Duration::from_secs(5), || gw.counters().logouts == 1).await);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(gw.live_sessions(), 1);
}

#[tokio::test]
async fn a_logout_without_budget_is_left_to_the_detached_one() {
    let gw = Gateway::start(Script::default()).await;
    let endpoint = Endpoint::new(&gw.config(gw.password_auth(OtpMode::None))).unwrap();
    let login = Login {
        cookie: gw.issue_cookie(),
        injected: false,
        one_time_used: false,
    };
    // A shutdown budget spent on LCP Terminate and close_notify leaves nothing inline.
    assert!(
        !SessionGuard::new(&endpoint, &login)
            .logout_within(Duration::ZERO)
            .await
    );
    assert!(eventually(Duration::from_secs(5), || gw.counters().logouts == 1).await);
    // An abort in the middle of the inline logout hands over the same way.
    let login = Login {
        cookie: gw.issue_cookie(),
        injected: false,
        one_time_used: false,
    };
    let inline =
        tokio::spawn(SessionGuard::new(&endpoint, &login).logout_within(Duration::from_secs(5)));
    inline.abort();
    let _ = inline.await;
    assert!(eventually(Duration::from_secs(5), || gw.counters().logouts == 2).await);
}

#[tokio::test]
async fn no_secret_reaches_debug_output_or_errors() {
    let gw = Gateway::start(Script::default()).await;
    let password = Script::default().password;
    let engine = FortiSslEngine::new(gw.config(gw.password_auth(OtpMode::None))).unwrap();
    let debug = format!("{engine:?}");
    assert!(!debug.contains(&password), "{debug}");

    let cookie = gw.issue_cookie();
    let auth = Auth::Cookie(SecretString::from(cookie.expose_secret().to_owned()));
    let engine = FortiSslEngine::new(gw.config(auth)).unwrap();
    assert!(!format!("{engine:?}").contains(cookie.expose_secret()));

    let secret = "wrong-but-secret";
    let mut wrong = gw.config(gw.password_auth(OtpMode::None));
    if let Auth::Password { password, .. } = &mut wrong.auth {
        *password = SecretString::from(secret.to_owned());
    }
    let (ctx, _events, _cancel) = context(None);
    let err = FortiSslEngine::new(wrong)
        .unwrap()
        .connect(ctx)
        .await
        .err()
        .unwrap();
    assert!(matches!(err, VpnError::Rejected(_)), "{err}");
    let text = format!("{err} {err:?}");
    assert!(
        !text.contains(secret) && !text.contains(&password),
        "{text}"
    );
}

#[tokio::test]
async fn revocation_and_ca_validity_are_checked_before_any_login() {
    let gw = Gateway::start(Script::default()).await;
    let with = |crl: String| format!("{}{crl}", gw.ca_pem);
    let other = Gateway::start(Script::default()).await;
    for (ca_pem, refusal) in [
        (with(gw.crl(false, 5)), None),
        (with(gw.crl(true, 5)), Some("Revoked")),
        (with(gw.crl(false, -1)), Some("revocation list expired")),
        // Both fixture CAs have the same name, so this list fails on its signature.
        (with(other.crl(false, 5)), Some("BadSignature")),
        (
            vpn_trust::testing::expired_ca().pem(),
            Some("CA certificate has expired"),
        ),
    ] {
        let logins = gw.counters().login_posts;
        let mut config = gw.config(gw.password_auth(OtpMode::None));
        config.ca_pem = ca_pem;
        let engine = FortiSslEngine::new(config).unwrap();
        let (ctx, _events, cancel) = context(None);
        match (engine.connect(ctx).await, refusal) {
            (Ok(tunnel), None) => {
                cancel.cancel();
                tunnel.driver.await.unwrap().unwrap();
            }
            (Err(VpnError::Rejected(why)), Some(expected)) => {
                assert!(why.contains(expected), "{why}");
                assert_eq!(gw.counters().login_posts, logins);
            }
            (outcome, _) => panic!("{:?}, expected {refusal:?}", outcome.err()),
        }
    }
    let mut config = gw.config(gw.password_auth(OtpMode::None));
    config.ca_pem = with(gw.ca_pem.replace("CERTIFICATE", "X509 CRL"));
    assert!(matches!(
        FortiSslEngine::new(config),
        Err(VpnError::Config(why)) if why.contains("revocation list")
    ));
}
