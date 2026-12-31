use std::net::Ipv4Addr;

use bytes::Bytes;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::config::tests::config;
use crate::handshake::tests::{ASSIGNED, ASSIGNED6, Behaviour, Gateway, IDENTITY, PASSWORD, serve};
use crate::verifier::tests::{GATEWAY, TestCa};

fn selector(start: Ipv4Addr, end: Ipv4Addr) -> TrafficSelector {
    TrafficSelector {
        ip_protocol: 0,
        start_port: 0,
        end_port: 65535,
        start: IpAddr::V4(start),
        end: IpAddr::V4(end),
    }
}

fn context(
    cancel: &CancellationToken,
) -> (EngineContext, tokio::sync::mpsc::Receiver<SessionEvent>) {
    let (events, events_rx) = tokio::sync::mpsc::channel(64);
    let ctx = EngineContext {
        cancel: cancel.clone(),
        legacy: vpn_core::LegacyReporter::new(events.clone()),
        events,
        packet_capacity: 64,
        deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
        prompter: None,
    };
    (ctx, events_rx)
}

/// Leak-audit marker. `scripts/leak/audit.sh` traces this test with strace and applies
/// its rules between the `session-begin` and `session-end` opens; `endpoint/<ip:port>`
/// names the only outside destination the session may send to. The opens fail
/// harmlessly; strace records their paths.
fn audit(marker: &str) {
    eprintln!("AUDIT {marker}");
    let _ = std::fs::File::open(format!("/vpnrs-audit/{marker}"));
}

#[tokio::test(start_paused = true)]
async fn one_packet_echoes_through_connect_and_the_packet_channel() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    cfg.eap_identity = IDENTITY.into();
    cfg.eap_password = Some(crate::config::EapPassword::new(PASSWORD.into()));
    let engine = IpsecEngine::new(cfg).unwrap();
    assert_eq!(engine.capabilities(), IpsecEngine::static_capabilities());
    let cancel = CancellationToken::new();
    let (ctx, mut events) = context(&cancel);
    audit(&format!("endpoint/{addr}"));
    audit("session-begin");
    let mut tunnel = engine.connect(ctx).await.unwrap();
    assert_eq!(
        events.recv().await,
        Some(SessionEvent::RemoteSelected { remote: addr })
    );
    assert_eq!(events.recv().await, Some(SessionEvent::HandshakeCompleted));
    assert_eq!(
        tunnel.config.addresses,
        vec!["10.209.0.2/32".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        tunnel.config.routes,
        vec!["10.209.0.1/32".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        tunnel.config.dns,
        vec![IpAddr::V4(Ipv4Addr::new(10, 209, 0, 1))]
    );
    assert_eq!(tunnel.config.mtu, crate::DEFAULT_MTU);

    let mut packet = vec![0u8; 84];
    packet[0] = 0x45;
    packet[12..16].copy_from_slice(&ASSIGNED.octets());
    packet[16..20].copy_from_slice(&[10, 209, 0, 1]);
    packet[20] = 8; // ICMP echo request
    tunnel
        .packets
        .tx
        .send(Bytes::from(packet.clone()))
        .await
        .unwrap();
    let echo = tunnel.packets.rx.recv().await.unwrap();
    assert_eq!(echo[12..16], [10, 209, 0, 1]);
    assert_eq!(echo[16..20], ASSIGNED.octets());
    assert_eq!(echo[20..], packet[20..]);

    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    audit("session-end");
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert_eq!(gw.deletes, 1, "the DELETE on exit reached the gateway");
    // One IV counter across the handshake and the driver: no (key, IV) pair repeats.
    let ivs: Vec<u64> = gw
        .client_ivs
        .iter()
        .map(|iv| u64::from_be_bytes(*iv))
        .collect();
    assert!(ivs.len() >= 5, "{ivs:?}");
    assert!(
        ivs.windows(2).all(|w| w[0] < w[1]),
        "IVs repeat or go back: {ivs:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn cancelled_before_the_handshake() {
    let ca = TestCa::new("engine ca");
    let mut cfg = config("127.0.0.1:9".parse().unwrap(), ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    let engine = IpsecEngine::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let (ctx, _events) = context(&cancel);
    assert!(matches!(
        engine.connect(ctx).await,
        Err(VpnError::Cancelled)
    ));
}

#[test]
fn traffic_selectors_become_routes() {
    let tunnel = |routes| TunnelParams {
        address: ASSIGNED,
        address6: None,
        dns: vec![],
        routes,
        local_selectors: vec![],
        subnets: vec![],
        subnets6: vec![],
    };
    let one = selector(Ipv4Addr::new(10, 209, 0, 1), Ipv4Addr::new(10, 209, 0, 1));
    let range = selector(Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 2, 255));
    let all = selector(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST);
    let (config, _) = tunnel_config(&tunnel(vec![one, range]), 1400, false).unwrap();
    let nets: Vec<String> = config.routes.iter().map(ToString::to_string).collect();
    assert_eq!(nets, ["10.209.0.1/32", "10.0.0.0/23", "10.0.2.0/24"]);
    assert_eq!(
        config.addresses,
        vec!["10.209.0.2/32".parse::<IpNet>().unwrap()]
    );
    let (full, _) = tunnel_config(&tunnel(vec![all]), 1400, false).unwrap();
    assert_eq!(full.routes, vec!["0.0.0.0/0".parse::<IpNet>().unwrap()]);
    let v6 = TrafficSelector {
        start: "::".parse().unwrap(),
        end: "::1".parse().unwrap(),
        ..one
    };
    assert!(matches!(
        tunnel_config(&tunnel(vec![v6]), 1400, false),
        Err(VpnError::Rejected(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn a_failure_after_the_handshake_deletes_the_ike_sa() {
    let ca = TestCa::new("engine ca");
    let mut behaviour = Behaviour::default();
    behaviour.tsr_ipv6_only = true;
    let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    cfg.eap_identity = IDENTITY.into();
    cfg.eap_password = Some(crate::config::EapPassword::new(PASSWORD.into()));
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(
        matches!(r, Err(VpnError::Rejected(ref why)) if why.contains("no IPv4 network")),
        "{:?}",
        r.err()
    );
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert!(gw.established);
    assert_eq!(gw.deletes, 1);
}

fn mfa_config(addr: std::net::SocketAddr, ca: &TestCa, password: &str) -> IpsecConfig {
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    cfg.eap_identity = IDENTITY.into();
    cfg.eap_password = Some(crate::config::EapPassword::new(password.into()));
    cfg
}

#[tokio::test(start_paused = true)]
async fn the_one_time_code_is_prompted_without_spending_the_connect_time_and_appended() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    // The gateway's password is PASSWORD; the code supplies its tail.
    let split = PASSWORD.len() - 4;
    let mut cfg = mfa_config(addr, &ca, &PASSWORD[..split]);
    cfg.otp = OtpMode::Append;
    let (prompter, mut answers) = vpn_core::prompt_channel(1);
    let answerer = tokio::spawn(async move {
        let pending = answers.requests.recv().await.unwrap();
        assert!(matches!(pending.request, PromptRequest::Otp { .. }));
        // Far longer than the 15 s connect timeout: the prompt pauses it.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(answers.answer(
            pending.id,
            vpn_core::PromptAnswer::Text(PASSWORD[split..].to_string().into())
        ));
        answers
    });
    let cancel = CancellationToken::new();
    let (mut ctx, _events) = context(&cancel);
    ctx.deadline =
        vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::from_secs(300));
    ctx.prompter = Some(std::sync::Arc::new(prompter));
    let tunnel = IpsecEngine::new(cfg).unwrap().connect(ctx).await.unwrap();
    let _answers = answerer.await.unwrap();
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    assert!(gateway.await.unwrap().established);
}

#[tokio::test(start_paused = true)]
async fn a_one_time_code_without_a_prompter_fails_before_any_ike_traffic() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.otp = OtpMode::Append;
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(matches!(r, Err(VpnError::Rejected(_))), "{:?}", r.err());
    stop.send(()).unwrap();
    assert_eq!(gateway.await.unwrap().distinct_requests, 0);
}

/// Answers each prompt in turn from `answers` (`None` dismisses it); the task returns
/// the requests seen.
fn answer_prompts(
    answers: Vec<Option<&'static str>>,
) -> (
    std::sync::Arc<vpn_core::ChannelPrompter>,
    tokio::task::JoinHandle<Vec<PromptRequest>>,
) {
    let (prompter, mut channel) = vpn_core::prompt_channel(1);
    let task = tokio::spawn(async move {
        let mut seen = Vec::new();
        for answer in answers {
            let Some(pending) = channel.requests.recv().await else {
                break;
            };
            seen.push(pending.request);
            let reply = match answer {
                Some(text) => vpn_core::PromptAnswer::Text(text.to_string().into()),
                None => vpn_core::PromptAnswer::Dismissed,
            };
            channel.answer(pending.id, reply);
        }
        seen
    });
    (std::sync::Arc::new(prompter), task)
}

#[tokio::test(start_paused = true)]
async fn a_missing_password_is_prompted_before_any_ike_traffic() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.eap_password = None;
    let engine = IpsecEngine::new(cfg).unwrap();
    assert!(engine.config.needs_prompter());
    let (prompter, asked) = answer_prompts(vec![Some(PASSWORD)]);
    let cancel = CancellationToken::new();
    let (mut ctx, _events) = context(&cancel);
    ctx.deadline =
        vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::from_secs(300));
    ctx.prompter = Some(prompter);
    let tunnel = engine.connect(ctx).await.unwrap();
    assert_eq!(
        asked.await.unwrap(),
        vec![PromptRequest::Secret {
            label: format!("IPsec password for {IDENTITY}")
        }]
    );
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    assert!(gateway.await.unwrap().established);
}

#[tokio::test(start_paused = true)]
async fn the_password_is_prompted_before_the_one_time_code() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    // The gateway's password is PASSWORD; the code supplies its tail.
    let split = PASSWORD.len() - 4;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.eap_password = None;
    cfg.otp = OtpMode::Append;
    let (prompter, asked) =
        answer_prompts(vec![Some(&PASSWORD[..split]), Some(&PASSWORD[split..])]);
    let cancel = CancellationToken::new();
    let (mut ctx, _events) = context(&cancel);
    ctx.deadline =
        vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::from_secs(300));
    ctx.prompter = Some(prompter);
    let tunnel = IpsecEngine::new(cfg).unwrap().connect(ctx).await.unwrap();
    let asked = asked.await.unwrap();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        matches!(asked[0], PromptRequest::Secret { .. }),
        "{asked:?}"
    );
    assert!(matches!(asked[1], PromptRequest::Otp { .. }), "{asked:?}");
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    assert!(gateway.await.unwrap().established);
}

#[tokio::test(start_paused = true)]
async fn a_dismissed_password_prompt_cancels_before_any_ike_traffic() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.eap_password = None;
    cfg.otp = OtpMode::Append;
    let (prompter, asked) = answer_prompts(vec![None]);
    let cancel = CancellationToken::new();
    let (mut ctx, _events) = context(&cancel);
    ctx.deadline =
        vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::from_secs(300));
    ctx.prompter = Some(prompter);
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(matches!(r, Err(VpnError::Cancelled)), "{:?}", r.err());
    assert_eq!(
        asked.await.unwrap().len(),
        1,
        "no code is asked after a dismissal"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    stop.send(()).unwrap();
    assert_eq!(gateway.await.unwrap().distinct_requests, 0);
}

#[tokio::test(start_paused = true)]
async fn a_missing_password_without_a_prompter_is_rejected_before_any_ike_traffic() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.eap_password = None;
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(matches!(r, Err(VpnError::Rejected(_))), "{:?}", r.err());
    tokio::time::sleep(Duration::from_millis(50)).await;
    stop.send(()).unwrap();
    assert_eq!(gateway.await.unwrap().distinct_requests, 0);
}

#[tokio::test(start_paused = true)]
async fn an_empty_entered_password_is_rejected_before_any_ike_traffic() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.eap_password = None;
    let (prompter, _asked) = answer_prompts(vec![Some("")]);
    let cancel = CancellationToken::new();
    let (mut ctx, _events) = context(&cancel);
    ctx.deadline =
        vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::from_secs(300));
    ctx.prompter = Some(prompter);
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(
        matches!(r, Err(VpnError::Rejected(ref m)) if m.contains("empty")),
        "{:?}",
        r.err()
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    stop.send(()).unwrap();
    assert_eq!(gateway.await.unwrap().distinct_requests, 0);
}

#[tokio::test(start_paused = true)]
async fn a_gateway_host_name_is_resolved_when_connecting() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.gateway = format!("localhost:{}", addr.port());
    let cancel = CancellationToken::new();
    let (ctx, mut events) = context(&cancel);
    let tunnel = IpsecEngine::new(cfg).unwrap().connect(ctx).await.unwrap();
    // The event names the resolved address, not the configured host name.
    assert_eq!(
        events.recv().await,
        Some(SessionEvent::RemoteSelected { remote: addr })
    );
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    assert!(gateway.await.unwrap().established);
}

#[tokio::test]
async fn an_unresolvable_gateway_is_a_retryable_error() {
    let ca = TestCa::new("engine ca");
    let mut cfg = mfa_config("127.0.0.1:9".parse().unwrap(), &ca, PASSWORD);
    // `.invalid` never resolves (RFC 6761).
    cfg.gateway = "gateway.invalid:4500".into();
    let (ctx, _events) = context(&CancellationToken::new());
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(
        matches!(r, Err(VpnError::Handshake(ref m)) if m.contains("gateway.invalid")),
        "{:?}",
        r.err()
    );
}

#[tokio::test(start_paused = true)]
async fn a_held_password_verdict_is_awaited_with_push_wait_and_reported_pending() {
    let ca = TestCa::new("engine ca");
    let mut behaviour = Behaviour::default();
    behaviour.hold_verdict = Some(Duration::from_secs(20));
    let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.push_wait = Some(Duration::from_secs(30));
    let cancel = CancellationToken::new();
    let (ctx, mut events) = context(&cancel);
    let started = tokio::time::Instant::now();
    let tunnel = IpsecEngine::new(cfg).unwrap().connect(ctx).await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(20));
    let mut seen = Vec::new();
    while let Ok(e) = events.try_recv() {
        seen.push(e);
    }
    assert!(
        seen.iter()
            .any(|e| matches!(e, SessionEvent::PushPending { .. })),
        "{seen:?}"
    );
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert!(gw.established);
    assert_eq!(gw.verdict_requests, 1);
}

#[tokio::test(start_paused = true)]
async fn a_push_that_is_never_answered_is_rejected_without_a_restart() {
    let ca = TestCa::new("engine ca");
    let mut behaviour = Behaviour::default();
    behaviour.hold_verdict = Some(Duration::from_secs(600));
    let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let mut cfg = mfa_config(addr, &ca, PASSWORD);
    cfg.push_wait = Some(Duration::from_secs(5));
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let r = IpsecEngine::new(cfg).unwrap().connect(ctx).await;
    assert!(
        matches!(r, Err(VpnError::Rejected(ref why)) if why.contains("did not answer the password")),
        "{:?}",
        r.err()
    );
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert_eq!(gw.init_count, 1);
    assert_eq!(gw.verdict_requests, 1);
    assert_eq!(gw.deletes, 1, "the authenticated SA was deleted");
}

/// A network that fails while the gateway checks a password must not end a session for
/// good: no person was asked for anything.
#[tokio::test(start_paused = true)]
async fn an_unanswered_password_alone_may_be_tried_again() {
    let ca = TestCa::new("engine ca");
    let mut behaviour = Behaviour::default();
    behaviour.hold_verdict = Some(Duration::from_secs(600));
    let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let cancel = CancellationToken::new();
    let (ctx, mut events) = context(&cancel);
    let engine = IpsecEngine::new(mfa_config(addr, &ca, PASSWORD)).unwrap();
    let r = engine.connect(ctx).await;
    assert!(
        matches!(r, Err(VpnError::Handshake(ref why)) if why.contains("did not answer the password")),
        "{:?}",
        r.err()
    );
    while let Ok(e) = events.try_recv() {
        assert!(!matches!(e, SessionEvent::PushPending { .. }), "{e:?}");
    }
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert_eq!((gw.init_count, gw.verdict_requests), (1, 1));
    assert_eq!(gw.deletes, 1, "the authenticated SA was deleted");
}

fn net(s: &str) -> ipnet::Ipv4Net {
    s.parse().unwrap()
}

fn routes_of(config: &TunnelConfig) -> Vec<String> {
    config.routes.iter().map(ToString::to_string).collect()
}

#[test]
fn configuration_subnets_narrow_the_traffic_selectors() {
    let all = selector(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST);
    let params = |routes, subnets, dns: Vec<[u8; 4]>| TunnelParams {
        address: ASSIGNED,
        address6: None,
        dns: dns.into_iter().map(|d| IpAddr::V4(d.into())).collect(),
        routes,
        local_selectors: vec![],
        subnets,
        subnets6: vec![],
    };
    // Full tunnel: a FortiGate offering 0.0.0.0/0 both ways.
    let (full, warnings) = tunnel_config(
        &params(vec![all], vec![net("0.0.0.0/0")], vec![[8, 8, 8, 8]]),
        1400,
        false,
    )
    .unwrap();
    assert_eq!(routes_of(&full), ["0.0.0.0/0"]);
    assert_eq!(full.dns, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
    assert!(warnings.is_empty());

    // Split include under a full TSr: an inside DNS server is covered, an outside one
    // gets a host route, so the resolver keeps both.
    let (split, warnings) = tunnel_config(
        &params(
            vec![all],
            vec![net("10.20.0.0/16"), net("172.16.5.0/24")],
            vec![[10, 20, 0, 53], [192, 0, 2, 53]],
        ),
        1400,
        false,
    )
    .unwrap();
    assert_eq!(
        routes_of(&split),
        ["10.20.0.0/16", "172.16.5.0/24", "192.0.2.53/32"]
    );
    assert_eq!(split.dns.len(), 2);
    assert!(warnings.is_empty());

    // A narrow TSr: a subnet outside it is dropped, one wider than it is cut down to it,
    // and a DNS server outside it is dropped with a warning.
    let tsr = selector(Ipv4Addr::new(10, 20, 0, 0), Ipv4Addr::new(10, 20, 255, 255));
    let (narrow, warnings) = tunnel_config(
        &params(
            vec![tsr],
            vec![net("10.0.0.0/8"), net("192.168.1.0/24")],
            vec![[10, 20, 0, 53], [192, 0, 2, 53]],
        ),
        1400,
        false,
    )
    .unwrap();
    assert_eq!(routes_of(&narrow), ["10.20.0.0/16"]);
    assert_eq!(narrow.dns, vec![IpAddr::V4(Ipv4Addr::new(10, 20, 0, 53))]);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("192.0.2.53"), "{warnings:?}");

    // Every subnet outside TSr fails closed instead of falling back to TSr.
    assert!(matches!(
        tunnel_config(&params(vec![tsr], vec![net("192.168.1.0/24")], vec![]), 1400, false),
        Err(VpnError::Rejected(ref why)) if why.contains("outside its traffic selectors")
    ));
}

#[test]
fn a_kept_dns_server_is_reachable_through_the_routes() {
    // The resolver keeps a server only if a route covers it.
    let tsr = selector(Ipv4Addr::new(10, 20, 0, 0), Ipv4Addr::new(10, 20, 255, 255));
    let (config, _) = tunnel_config(
        &TunnelParams {
            address: ASSIGNED,
            address6: None,
            dns: vec![IpAddr::V4(Ipv4Addr::new(10, 20, 9, 9))],
            routes: vec![tsr],
            local_selectors: vec![],
            subnets: vec![net("10.20.1.0/24")],
            subnets6: vec![],
        },
        1400,
        false,
    )
    .unwrap();
    for server in &config.dns {
        assert!(config.routes.iter().any(|r| r.contains(server)), "{server}");
    }
}

#[test]
fn each_family_has_its_own_routes() {
    let selector6 = |start: &str, end: &str| TrafficSelector {
        start: start.parse().unwrap(),
        end: end.parse().unwrap(),
        ..crate::testing::any_ipv6()
    };
    let all = [crate::testing::any_ipv4(), crate::testing::any_ipv6()];
    let params = |routes: &[TrafficSelector], subnets6: &[&str], dns: &[&str]| TunnelParams {
        address: ASSIGNED,
        address6: Some(ASSIGNED6),
        dns: dns.iter().map(|d| d.parse().unwrap()).collect(),
        routes: routes.to_vec(),
        local_selectors: vec![],
        subnets: vec![],
        subnets6: subnets6.iter().map(|s| s.parse().unwrap()).collect(),
    };
    let (full, warnings) = tunnel_config(&params(&all, &[], &["fd00:d1::53"]), 1400, true).unwrap();
    assert_eq!(routes_of(&full), ["0.0.0.0/0", "::/0"]);
    assert_eq!(
        full.addresses,
        [
            "10.209.0.2/32".parse().unwrap(),
            "fd00:d1::2/128".parse().unwrap()
        ]
    );
    assert_eq!(full.dns.len(), 1);
    assert!(warnings.is_empty(), "{warnings:?}");

    // IPv6 subnets narrow IPv6 only, and an inside DNS server gets a host route.
    let (split, warnings) = tunnel_config(
        &params(
            &all,
            &["fd00:a::/64", "fd00:b::/48"],
            &["fd00:a::53", "fd00:c::53"],
        ),
        1400,
        true,
    )
    .unwrap();
    assert_eq!(
        routes_of(&split),
        ["0.0.0.0/0", "fd00:a::/64", "fd00:b::/48", "fd00:c::53/128"]
    );
    assert!(warnings.is_empty(), "{warnings:?}");

    // A range that is no single network, and a DNS server outside every selector.
    let range = selector6("fd00:d1::", "fd00:d1:0:2:ffff:ffff:ffff:ffff");
    let (config, warnings) = tunnel_config(
        &params(&[all[0], range], &[], &["2001:db8::53"]),
        1400,
        true,
    )
    .unwrap();
    assert_eq!(
        routes_of(&config),
        ["0.0.0.0/0", "fd00:d1::/63", "fd00:d1:0:2::/64"]
    );
    assert!(config.dns.is_empty());
    assert!(
        matches!(&warnings[..], [w] if w.contains("2001:db8::53")),
        "{warnings:?}"
    );

    // Repeated and overlapping selectors and subnets give each network once.
    let (config, _) = tunnel_config(
        &params(
            &[all[0], range, range, range],
            &["::/0", "::/0", "fd00:d1::/64"],
            &[],
        ),
        1400,
        true,
    )
    .unwrap();
    assert_eq!(
        routes_of(&config),
        ["0.0.0.0/0", "fd00:d1::/63", "fd00:d1:0:2::/64"]
    );

    // Addresses that the packet filter never lets into a tunnel are no DNS servers.
    for server in ["fe80::53", "::ffff:10.0.0.53", "::1", "ff02::fb"] {
        let (config, warnings) = tunnel_config(&params(&all, &[], &[server]), 1400, true).unwrap();
        assert!(config.dns.is_empty(), "{server}");
        assert!(
            matches!(&warnings[..], [w] if w.contains("no address inside a tunnel")),
            "{warnings:?}"
        );
    }

    // An IPv6 address without an IPv6 network, or subnets outside the selectors, leaves
    // IPv4 alone and says so.
    let outside = params(&[all[0], range], &["fd00:ff::/64"], &["fd00:d1::53"]);
    for tunnel in [params(&all[..1], &[], &["fd00:d1::53"]), outside] {
        let (config, warnings) = tunnel_config(&tunnel, 1400, true).unwrap();
        assert_eq!(routes_of(&config), ["0.0.0.0/0"]);
        assert_eq!(config.addresses.len(), 1);
        assert!(config.dns.is_empty());
        assert!(
            matches!(&warnings[..], [w] if w.contains("only IPv4")),
            "{warnings:?}"
        );
    }
}

/// An IPv6 packet from `source` to `destination` with an empty UDP datagram.
fn udp6(source: &str, destination: &str) -> Vec<u8> {
    let mut packet = vec![0u8; 48];
    packet[0] = 0x60;
    packet[5] = 8;
    packet[6] = 17;
    packet[7] = 64;
    let octets = |a: &str| a.parse::<std::net::Ipv6Addr>().unwrap().octets();
    packet[8..24].copy_from_slice(&octets(source));
    packet[24..40].copy_from_slice(&octets(destination));
    packet
}

#[tokio::test(start_paused = true)]
async fn a_dual_stack_gateway_gives_ipv6_only_when_asked() {
    for (ipv6, dual_stack) in [(true, true), (true, false), (false, true)] {
        let ca = TestCa::new("engine ca");
        let mut behaviour = Behaviour::default();
        behaviour.dual_stack = dual_stack;
        let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
        let mut cfg = mfa_config(addr, &ca, PASSWORD);
        cfg.ipv6 = ipv6;
        let cancel = CancellationToken::new();
        let (ctx, mut events) = context(&cancel);
        let mut tunnel = IpsecEngine::new(cfg).unwrap().connect(ctx).await.unwrap();
        let both = ipv6 && dual_stack;
        assert_eq!(tunnel.config.addresses.len(), 1 + usize::from(both));
        assert_eq!(
            tunnel.config.routes.iter().any(|r| r.addr().is_ipv6()),
            both
        );
        let mut warned = false;
        while let Ok(event) = events.try_recv() {
            warned |= matches!(event, SessionEvent::Warning(w) if w.contains("only IPv4"));
        }
        assert_eq!(warned, ipv6 && !dual_stack);
        if both {
            let packet = Bytes::from(udp6("fd00:d1::2", "fd00:d1::1"));
            tunnel.packets.tx.send(packet.clone()).await.unwrap();
            let echo = tunnel.packets.rx.recv().await.unwrap();
            assert_eq!(echo[8..24], packet[24..40]);
            assert_eq!(echo[24..40], packet[8..24]);
        }
        cancel.cancel();
        assert!(tunnel.driver.await.unwrap().is_ok());
        stop.send(()).unwrap();
        gateway.await.unwrap();
    }
}

/// Connects to a gateway that accepts only AES-256-CBC with `integ` and echoes one ICMP
/// packet through ESP.
async fn cbc_echo(integ: crate::cbc_hmac::Integ) {
    let ca = TestCa::new("engine ca");
    let mut behaviour = Behaviour::default();
    behaviour.cbc_only = Some(integ);
    let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let cfg = mfa_config(addr, &ca, PASSWORD);
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let mut tunnel = IpsecEngine::new(cfg).unwrap().connect(ctx).await.unwrap();
    let mut packet = vec![0u8; 84];
    packet[0] = 0x45;
    packet[12..16].copy_from_slice(&ASSIGNED.octets());
    packet[16..20].copy_from_slice(&[10, 209, 0, 1]);
    packet[20] = 8;
    tunnel
        .packets
        .tx
        .send(Bytes::from(packet.clone()))
        .await
        .unwrap();
    let echo = tunnel.packets.rx.recv().await.unwrap();
    assert_eq!(echo[20..], packet[20..], "{integ:?}");
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    assert!(gateway.await.unwrap().established);
}

#[tokio::test(start_paused = true)]
async fn a_cbc_only_gateway_connects_by_default_with_each_integrity() {
    for integ in crate::cbc_hmac::Integ::ALL {
        cbc_echo(integ).await;
    }
}

/// Hands each installed tunnel generation's packet channel to the test, as a session
/// installs each generation's stack.
struct Generations(tokio::sync::mpsc::UnboundedSender<vpn_core::NetstackPackets>);

#[async_trait::async_trait]
impl vpn_core::GenerationHandler for Generations {
    async fn install(
        &self,
        _config: &TunnelConfig,
        packets: vpn_core::NetstackPackets,
    ) -> vpn_core::Result<()> {
        self.0
            .send(packets)
            .map_err(|_| VpnError::Engine("test stopped".into()))
    }

    async fn retire(&self) {}
}

/// Connects a managed session whose gateway stops answering liveness checks on its
/// first IKE SA, so the first tunnel is lost.
async fn connect_losing_session(
    behaviour: Behaviour,
) -> (
    vpn_core::TunnelSession,
    tokio::sync::mpsc::UnboundedReceiver<vpn_core::NetstackPackets>,
    tokio::task::JoinHandle<Gateway>,
    tokio::sync::oneshot::Sender<()>,
) {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(behaviour, &ca)).await;
    let engine = IpsecEngine::new(mfa_config(addr, &ca, PASSWORD)).unwrap();
    let (tx, generations) = tokio::sync::mpsc::unbounded_channel();
    let session = vpn_core::TunnelSession::connect_managed(
        std::sync::Arc::new(engine),
        vpn_core::SessionOptions::default(),
        std::sync::Arc::new(Generations(tx)),
    )
    .await
    .unwrap();
    (session, generations, gateway, stop)
}

/// Sends an ICMP echo request from `from` to the gateway's inner address and checks
/// that the gateway's echo comes back.
async fn icmp_echo(packets: &mut vpn_core::NetstackPackets, from: Ipv4Addr) {
    let mut packet = vec![0u8; 84];
    packet[0] = 0x45;
    packet[12..16].copy_from_slice(&from.octets());
    packet[16..20].copy_from_slice(&[10, 209, 0, 1]);
    packet[20] = 8;
    packets.tx.send(Bytes::from(packet)).await.unwrap();
    let echo = packets.rx.recv().await.unwrap();
    assert_eq!(echo[12..16], [10, 209, 0, 1]);
    assert_eq!(echo[16..20], from.octets());
}

#[tokio::test(start_paused = true)]
async fn a_lost_tunnel_rebinds_with_a_new_generation() {
    let mut behaviour = Behaviour::default();
    behaviour.silent_liveness_first_sa = true;
    let (mut session, mut generations, gateway, stop) = connect_losing_session(behaviour).await;
    let mut events = session.take_events().unwrap();
    let mut first = generations.recv().await.unwrap();
    icmp_echo(&mut first, ASSIGNED).await;

    // The unanswered liveness check ends the first tunnel; the session reconnects.
    let mut second = generations.recv().await.unwrap();
    let mut state = session.watch_state();
    state
        .wait_for(|s| *s == vpn_core::SessionState::Connected)
        .await
        .unwrap();
    let mut seen = Vec::new();
    while let Ok(e) = events.try_recv() {
        seen.push(e);
    }
    assert!(
        seen.contains(&SessionEvent::StateChanged(
            vpn_core::SessionState::Reconnecting { attempt: 0 }
        )),
        "{seen:?}"
    );
    // The first generation's channel is closed in both directions.
    assert!(first.tx.send(Bytes::from_static(&[0x45])).await.is_err());
    assert!(first.rx.recv().await.is_none());
    icmp_echo(&mut second, ASSIGNED).await;

    session.disconnect().await.unwrap();
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert_eq!(gw.init_count, 2, "one IKE SA per generation");
    assert_eq!(gw.deletes, 1, "only the second IKE SA was deleted on exit");
}

#[tokio::test(start_paused = true)]
async fn a_rebind_with_another_address_fails_the_session() {
    let mut behaviour = Behaviour::default();
    behaviour.silent_liveness_first_sa = true;
    behaviour.later_address = Some(Ipv4Addr::new(10, 209, 0, 3));
    let (mut session, mut generations, gateway, stop) = connect_losing_session(behaviour).await;
    let mut events = session.take_events().unwrap();
    let _first = generations.recv().await.unwrap();

    let mut state = session.watch_state();
    state
        .wait_for(|s| *s == vpn_core::SessionState::Failed)
        .await
        .unwrap();
    let mut seen = Vec::new();
    while let Ok(e) = events.try_recv() {
        seen.push(e);
    }
    assert!(
        seen.iter().any(|e| matches!(
            e,
            SessionEvent::Warning(w) if w.contains("negotiated tunnel configuration changed")
        )),
        "{seen:?}"
    );
    assert!(
        generations.try_recv().is_err(),
        "the mismatched tunnel was installed"
    );
    session.disconnect().await.unwrap();
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert_eq!(gw.init_count, 2);
}

/// A gateway `AUTH_LIFETIME` ends the first tunnel at 90 % of it; the session rebinds with
/// a fresh handshake before the gateway would delete the IKE SA, and the first IKE SA is
/// deleted on the way out.
#[tokio::test(start_paused = true)]
async fn the_gateway_authentication_lifetime_rebinds_before_it_ends() {
    let mut behaviour = Behaviour::default();
    behaviour.auth_lifetime_first_sa = Some(100);
    let start = Instant::now();
    let (mut session, mut generations, gateway, stop) = connect_losing_session(behaviour).await;
    let mut events = session.take_events().unwrap();
    let mut first = generations.recv().await.unwrap();
    icmp_echo(&mut first, ASSIGNED).await;

    let mut second = generations.recv().await.unwrap();
    let rebound = start.elapsed();
    assert!(
        rebound >= Duration::from_secs(90) && rebound < Duration::from_secs(100),
        "{rebound:?}"
    );
    let mut state = session.watch_state();
    state
        .wait_for(|s| *s == vpn_core::SessionState::Connected)
        .await
        .unwrap();
    let mut seen = Vec::new();
    while let Ok(e) = events.try_recv() {
        seen.push(e);
    }
    assert!(
        seen.contains(&SessionEvent::StateChanged(
            vpn_core::SessionState::Reconnecting { attempt: 0 }
        )),
        "{seen:?}"
    );
    icmp_echo(&mut second, ASSIGNED).await;
    // The second IKE SA carries no lifetime: no third generation.
    tokio::time::sleep(Duration::from_secs(200)).await;
    assert!(generations.try_recv().is_err());

    session.disconnect().await.unwrap();
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert_eq!(gw.init_count, 2, "one IKE SA per generation");
    assert_eq!(
        gw.deletes, 2,
        "the first IKE SA was deleted before the rebind"
    );
}

/// The test hook reaches the driver: with a 30 s CHILD SA lifetime the client starts a
/// rekey, which this gateway leaves unanswered.
#[cfg(feature = "testing")]
#[tokio::test(start_paused = true)]
async fn test_lifetimes_shorten_the_rekey_time() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let engine = IpsecEngine::new(mfa_config(addr, &ca, PASSWORD))
        .unwrap()
        .with_test_lifetimes(Duration::from_secs(30), Duration::from_secs(3600))
        .unwrap();
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let tunnel = engine.connect(ctx).await.unwrap();
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(!tunnel.driver.is_finished());
    tokio::time::sleep(Duration::from_secs(6)).await;
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    let gw = gateway.await.unwrap();
    assert!(gw.create_child_requests >= 1, "no CHILD SA rekey request");
}

/// The test hook refuses a lifetime under a second, and one too long for the clock
/// neither panics nor rekeys.
#[cfg(feature = "testing")]
#[tokio::test(start_paused = true)]
async fn test_lifetimes_refuse_zero_and_survive_the_longest() {
    let ca = TestCa::new("engine ca");
    let (addr, gateway, stop) = serve(Gateway::new(Behaviour::default(), &ca)).await;
    let second = Duration::from_secs(1);
    for (child, ike) in [(Duration::ZERO, second), (second, Duration::ZERO)] {
        assert!(matches!(
            IpsecEngine::new(mfa_config(addr, &ca, PASSWORD))
                .unwrap()
                .with_test_lifetimes(child, ike),
            Err(VpnError::Config(_))
        ));
    }
    let engine = IpsecEngine::new(mfa_config(addr, &ca, PASSWORD))
        .unwrap()
        .with_test_lifetimes(Duration::MAX, Duration::MAX)
        .unwrap();
    let cancel = CancellationToken::new();
    let (ctx, _events) = context(&cancel);
    let tunnel = engine.connect(ctx).await.unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!tunnel.driver.is_finished());
    cancel.cancel();
    assert!(tunnel.driver.await.unwrap().is_ok());
    stop.send(()).unwrap();
    assert_eq!(gateway.await.unwrap().create_child_requests, 0);
}

/// Only a short pre-shared key is worth a warning, which tells nothing about the key.
#[tokio::test]
async fn a_short_pre_shared_key_is_reported_without_its_value_or_length() {
    for (key, warned) in [
        ("hunter2-hunter2-abc", true),
        ("hunter2-hunter2-abcd", false),
    ] {
        let config = IpsecConfig {
            gateway: "127.0.0.1:4500".into(),
            psk: Some(crate::IkePresharedKey::new(key.into())),
            ..IpsecConfig::default()
        };
        let (ctx, mut events) = context(&CancellationToken::new());
        super::reach(&config, &ctx, ctx.deadline.clone())
            .await
            .expect("a UDP socket");
        let warnings: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|e| match e {
                SessionEvent::Warning(w) => Some(w),
                _ => None,
            })
            .collect();
        assert_eq!(warnings.len(), usize::from(warned));
        assert!(
            warnings
                .iter()
                .all(|w| !w.contains("hunter2") && !w.contains("19"))
        );
    }
}
