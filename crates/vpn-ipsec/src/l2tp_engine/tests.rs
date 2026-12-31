use std::net::Ipv4Addr;

use vpn_l2tp::{EapTls, Gateway};

use super::*;
use crate::config::IkePresharedKey;
use crate::config::tests::config;
use crate::verifier::tests::{GATEWAY, TestCa};
use vpn_core::SecurityPolicy;

// The disposable PPP identities, shared by path with the session tests.
#[allow(clippy::duplicate_mod)]
#[path = "../../../vpn-l2tp/tests/common/eap_tls.rs"]
mod eap_tls;

const PASSWORD: &str = "not-a-real-password";

fn l2tp_config() -> L2tpConfig {
    let ca = TestCa::new("l2tp engine ca");
    let mut ipsec = config("192.0.2.1:4500".parse().unwrap(), ca.pem.clone());
    ipsec.gateway_id = GATEWAY.into();
    let (ppp, _) = eap_tls::identities(true);
    L2tpConfig::new(ipsec, ppp, vec!["198.51.100.0/24".parse().unwrap()])
}

#[test]
fn l2tp_config_debug_is_redacted() {
    let config = l2tp_config();
    let PppAuth::EapTls(ppp) = &config.ppp else {
        panic!("EAP-TLS")
    };
    let key = ppp.private_key.secret_der().to_vec();
    let shown = format!("{config:?}");
    assert!(!shown.contains(PASSWORD), "{shown}");
    // No run of the key's bytes, in Debug's decimal list form or as hex.
    let window = &key[key.len() / 2..key.len() / 2 + 8];
    let decimal = format!("{window:?}");
    let decimal = &decimal[1..decimal.len() - 1];
    let hex: String = window.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!shown.contains(decimal), "{shown}");
    assert!(!shown.to_lowercase().contains(&hex), "{shown}");
    assert!(shown.contains("ppp_private_key: \"<redacted>\""), "{shown}");
    assert!(shown.contains("EapPassword(<redacted>)"), "{shown}");
    assert!(shown.contains("198.51.100.0/24"), "{shown}");
    assert!(shown.contains("local_port: 1701"), "{shown}");
    let engine = L2tpEngine::new(l2tp_config()).unwrap();
    assert!(!format!("{engine:?}").contains(PASSWORD));
}

#[test]
fn config_needs_split_routes_a_port_and_usable_ppp_identities() {
    l2tp_config().validate().unwrap();
    for routes in [
        vec![],
        vec!["0.0.0.0/0".parse().unwrap()],
        vec!["198.51.100.1/24".parse().unwrap()],
        // Two halves that aggregate to a default route.
        vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()],
    ] {
        let config = L2tpConfig {
            routes,
            ..l2tp_config()
        };
        assert!(
            matches!(config.validate(), Err(VpnError::Config(_))),
            "{config:?}"
        );
    }
    let config = L2tpConfig {
        local_port: 0,
        ..l2tp_config()
    };
    assert!(matches!(config.validate(), Err(VpnError::Config(_))));
    let mut config = l2tp_config();
    let PppAuth::EapTls(ppp) = &mut config.ppp else {
        panic!("EAP-TLS")
    };
    ppp.identity.clear();
    assert!(matches!(
        L2tpEngine::new_rebinding(config),
        Err(VpnError::Config(_))
    ));
    let mut config = l2tp_config();
    config.ipsec.gateway_id.clear();
    assert!(L2tpEngine::new(config).is_err(), "the IPsec section too");
    let mut config = l2tp_config();
    config.ipsec.ipv6 = true;
    assert!(matches!(config.validate(), Err(VpnError::Config(m)) if m.contains("IKEv2")));
}

#[test]
fn a_one_shot_engine_hands_out_its_configuration_once() {
    let engine = L2tpEngine::new(l2tp_config()).unwrap();
    assert!(engine.config(&mut None).is_ok());
    assert!(matches!(
        engine.config(&mut None),
        Err(VpnError::Rejected(_))
    ));
    let engine = L2tpEngine::new_rebinding(l2tp_config()).unwrap();
    for _ in 0..3 {
        assert_eq!(engine.config(&mut None).unwrap().local_port, 1701);
    }
    let ipsec = crate::IpsecEngine::static_capabilities();
    assert_eq!(
        L2tpEngine::static_capabilities(),
        Capabilities {
            protocol: ProtocolKind::L2tp,
            ipv6: false,
            ..ipsec
        },
        "IPv4 only, userspace, interactive as for IPsec"
    );
}

#[test]
fn driver_mtu_holds_a_full_inner_packet_in_ppp_l2tp_ipv4_and_udp() {
    assert_eq!(DRIVER_MTU, 1438);
    assert_eq!(l2tp_session::MAX_MTU + 4 + 6 + 28, DRIVER_MTU);
}

#[test]
fn transport_endpoints_come_from_single_udp_selectors() {
    let host = |ip: [u8; 4], port| crate::l2tp_policy::selector(SocketAddrV4::new(ip.into(), port));
    assert_eq!(
        endpoint(&host([192, 0, 2, 7], 1701)),
        Some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 1701))
    );
    let mut range = host([192, 0, 2, 7], 1701);
    range.end_port = 1702;
    assert_eq!(endpoint(&range), None);
    let mut any = host([192, 0, 2, 7], 1701);
    any.ip_protocol = 0;
    assert_eq!(endpoint(&any), None);
    let mut wide = host([192, 0, 2, 7], 1701);
    wide.end = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
    assert_eq!(endpoint(&wide), None);
}

#[test]
fn ids_are_nonzero_and_fresh() {
    let a = fresh_ids().unwrap();
    let b = fresh_ids().unwrap();
    assert_ne!((a.tunnel, a.session), (b.tunnel, b.session));
}

#[test]
fn a_setup_that_lost_its_peer_is_a_handshake_failure_and_refusals_stay_terminal() {
    assert!(matches!(
        setup_failure(VpnError::TunnelLost("no SCCRP".into())),
        VpnError::Handshake(why) if why.contains("no SCCRP")
    ));
    assert!(matches!(
        setup_failure(VpnError::Rejected("auth".into())),
        VpnError::Rejected(_)
    ));
    let timeout = VpnError::Timeout {
        operation: "L2TP PPP negotiation",
        after: Duration::from_secs(30),
    };
    assert!(matches!(setup_failure(timeout), VpnError::Timeout { .. }));
}

#[tokio::test(start_paused = true)]
async fn the_driver_error_wins_when_the_driver_stopped_first() {
    let driver = tokio::spawn(async { Err(VpnError::TunnelLost("dead peer".into())) });
    let session = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Err(VpnError::TunnelLost("IPsec transport stopped".into()))
    };
    let result = supervise(session, driver, CancellationToken::new()).await;
    assert!(matches!(result, Err(VpnError::TunnelLost(why)) if why == "dead peer"));

    // A session that ended on its own keeps its result; the driver then stops cleanly.
    let driver = tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(())
    });
    let result = supervise(async { Ok(()) }, driver, CancellationToken::new()).await;
    assert!(result.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_driver_that_does_not_stop_is_cancelled_after_the_bound() {
    let cancel = CancellationToken::new();
    let watched = cancel.clone();
    let driver = tokio::spawn(async move {
        watched.cancelled().await;
        Ok(())
    });
    let start = tokio::time::Instant::now();
    let result = supervise(
        async { Err(VpnError::Rejected("auth".into())) },
        driver,
        cancel.clone(),
    )
    .await;
    assert!(matches!(result, Err(VpnError::Rejected(_))));
    assert_eq!(start.elapsed(), DRIVER_STOP);
    assert!(cancel.is_cancelled());
}

/// End-to-end composition against the scripted gateway as an L2TP/IPsec peer on loopback.
mod scripted_peer {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use bytes::Bytes;
    use rustls::{ServerConfig, ServerConnection};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tokio::time::timeout;
    use vpn_core::{
        GenerationHandler, NetstackPackets, SessionOptions, SessionState, TunnelConfig,
        TunnelSession,
    };
    use vpn_netstack::NetStack;

    use super::*;
    use crate::handshake::tests::Gateway;
    use crate::handshake::tests::l2tp_peer::{self, Path, serve_l2tp};
    use crate::l2tp_session::tests::lns::{self, DNS, LOCAL as LEASE, Lns, REMOTE, message};
    use crate::l2tp_session::tests::netstack;

    /// Upper bound of each step, in paused time.
    const STEP: Duration = Duration::from_secs(60);

    fn peer_config(gateway: SocketAddr, ca: &TestCa, ppp: EapTls) -> L2tpConfig {
        let mut ipsec = config(gateway, ca.pem.clone());
        ipsec.gateway_id = GATEWAY.into();
        let mut cfg = L2tpConfig::new(ipsec, ppp, vec!["198.51.100.0/24".parse().unwrap()]);
        cfg.local_port = l2tp_peer::LOCAL_PORT;
        cfg
    }

    /// Hands each installed generation's configuration and packet channel to the test.
    struct Generations(mpsc::UnboundedSender<(TunnelConfig, NetstackPackets)>);

    #[async_trait::async_trait]
    impl GenerationHandler for Generations {
        async fn install(
            &self,
            config: &TunnelConfig,
            packets: NetstackPackets,
        ) -> vpn_core::Result<()> {
            self.0
                .send((config.clone(), packets))
                .map_err(|_| VpnError::Engine("test stopped".into()))
        }

        async fn retire(&self) {}
    }

    /// Runs the LNS script for every call the gateway opens, each with its own TLS
    /// server under the one authority, and hands each set-up LNS to the test.
    fn answer_calls(
        mut calls: mpsc::UnboundedReceiver<vpn_core::EnginePackets>,
        authority: Arc<ServerConfig>,
    ) -> mpsc::UnboundedReceiver<Lns> {
        let (tx, ready) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(call) = calls.recv().await {
                let tls = ServerConnection::new(Arc::clone(&authority)).unwrap();
                let behaviour = lns::Behaviour {
                    omit_mru: true,
                    ..lns::Behaviour::default()
                };
                let lns = Lns::with_tls(call, behaviour, tls).set_up().await;
                if tx.send(lns).is_err() {
                    break;
                }
            }
        });
        ready
    }

    /// Relays between a generation's channel and the client stack, and returns the
    /// generation's channel once the session closed it.
    fn relay(mut generation: NetstackPackets) -> (NetstackPackets, JoinHandle<NetstackPackets>) {
        let (stack, mut inner) = vpn_core::packet_channel(64);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    p = generation.rx.recv() => match p {
                        Some(p) => { let _ = inner.to_netstack.send(p).await; }
                        None => return generation,
                    },
                    Some(p) = inner.from_netstack.recv() => {
                        let _ = generation.tx.send(p).await;
                    }
                }
            }
        });
        (stack, task)
    }

    /// The far side of the LNS.
    struct FarSide {
        /// A stack holding the LNS end of the link.
        stack: NetStack,
        /// The client's packets to the first IPCP DNS server, which the stack never sees.
        dns: mpsc::UnboundedReceiver<Bytes>,
        lns: JoinHandle<lns::Log>,
    }

    fn far_side(config: &TunnelConfig, lns: Lns) -> FarSide {
        let (tap, net) = vpn_core::packet_channel(64);
        let (packets, mut stack_end) = vpn_core::packet_channel(64);
        let (to_dns, dns) = mpsc::unbounded_channel();
        let NetstackPackets { tx, mut rx } = tap;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    p = rx.recv() => {
                        let Some(p) = p else { break };
                        if p.len() >= 24 && p[16..20] == DNS[0].octets() && p[22..24] == [0, 53] {
                            let _ = to_dns.send(p);
                        } else if stack_end.to_netstack.send(p).await.is_err() {
                            break;
                        }
                    }
                    Some(p) = stack_end.from_netstack.recv() => {
                        if tx.send(p).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let far = TunnelConfig {
            addresses: vec![IpNet::from(IpAddr::V4(REMOTE))],
            routes: vec![],
            dns: vec![],
            ..config.clone()
        };
        FarSide {
            stack: netstack(&far, packets),
            dns,
            lns: tokio::spawn(lns.serve(net)),
        }
    }

    /// UDP of `len` bytes each way, echoed by the far side.
    async fn udp_echo(client: &NetStack, server: &NetStack, len: usize) {
        let endpoint = SocketAddr::new(REMOTE.into(), 9000);
        let source = SocketAddr::new(LEASE.into(), 9100);
        let listener = server.udp_bind(endpoint).unwrap();
        let app = client.udp_bind(source).unwrap();
        let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        app.send_to(&bytes, endpoint).await.unwrap();
        let mut buf = vec![0; 2048];
        let (n, from) = listener.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], from), (&bytes[..], source));
        listener.send_to(&buf[..n], from).await.unwrap();
        let (n, from) = app.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], from), (&bytes[..], endpoint));
    }

    async fn tcp_echo(client: &NetStack, server: &NetStack) {
        let mut listener = server.tcp_listen(9001).await.unwrap();
        let far = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        };
        let near = async {
            let mut stream = client
                .tcp_connect(SocketAddr::new(REMOTE.into(), 9001))
                .await
                .unwrap();
            let payload: [u8; 4096] = std::array::from_fn(|i| (i % 239) as u8);
            stream.write_all(&payload).await.unwrap();
            let mut echo = [0; 4096];
            stream.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, payload);
        };
        tokio::join!(far, near);
    }

    /// A datagram to the first IPCP DNS server reaches its port 53 through the tunnel.
    async fn dns_reaches(client: &NetStack, dns: &mut mpsc::UnboundedReceiver<Bytes>) {
        let resolver = SocketAddr::new(DNS[0].into(), 53);
        let app = client
            .udp_bind(SocketAddr::new(LEASE.into(), 9153))
            .unwrap();
        app.send_to(b"query", resolver).await.unwrap();
        let packet = dns.recv().await.unwrap();
        assert_eq!(packet[12..16], LEASE.octets());
        assert_eq!(&packet[28..], b"query");
    }

    #[tokio::test(start_paused = true)]
    async fn managed_l2tp_session_echoes_resolves_and_recovers() {
        session_echoes_resolves_and_recovers(Path::Direct).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_l2tp_session_through_nat_echoes_resolves_and_recovers() {
        session_echoes_resolves_and_recovers(Path::Translated).await;
    }

    async fn session_echoes_resolves_and_recovers(path: Path) {
        let ca = TestCa::new("l2tp engine ca");
        let (addr, gateway, stop, peer) =
            serve_l2tp(Gateway::new(l2tp_peer::behaviour(path), &ca)).await;
        let (auth, authority) = eap_tls::repeatable(true);
        let mut ready = answer_calls(peer.calls, authority);
        let engine = L2tpEngine::new_rebinding(peer_config(addr, &ca, auth)).unwrap();
        let (tx, mut generations) = mpsc::unbounded_channel();
        let mut session = timeout(
            STEP,
            TunnelSession::connect_managed(
                Arc::new(engine),
                SessionOptions::default(),
                Arc::new(Generations(tx)),
            ),
        )
        .await
        .expect("connected in time")
        .unwrap();
        let mut events = session.take_events().unwrap();
        let (config, first) = generations.recv().await.unwrap();
        assert_eq!(&config, session.tunnel_config());
        assert_eq!(config.addresses, [IpNet::from(IpAddr::V4(LEASE))]);
        assert_eq!(config.mtu, 1400);
        let ipcp_dns: Vec<IpAddr> = DNS.iter().copied().map(IpAddr::V4).collect();
        assert_eq!(config.dns, ipcp_dns);

        let (stack, relayed) = relay(first);
        let client =
            NetStack::spawn(vpn_netstack::NetStackConfig::from_tunnel(&config), stack).unwrap();
        let FarSide {
            stack: server,
            mut dns,
            lns: first_lns,
        } = far_side(&config, ready.recv().await.unwrap());
        timeout(STEP, async {
            udp_echo(&client, &server, 996).await;
            // 1372 bytes of UDP payload: a full 1400-byte inner packet.
            udp_echo(&client, &server, 1400 - 28).await;
            tcp_echo(&client, &server).await;
            dns_reaches(&client, &mut dns).await;
        })
        .await
        .expect("UDP, TCP and DNS through the first generation");

        // The path goes silent; the session loses the tunnel and reconnects once.
        peer.blackhole.store(true, Ordering::SeqCst);
        let (again, second) = timeout(STEP * 5, generations.recv())
            .await
            .expect("a second generation")
            .unwrap();
        assert_eq!(again, config, "the same lease and settings");
        let mut state = session.watch_state();
        timeout(STEP, state.wait_for(|s| *s == SessionState::Connected))
            .await
            .unwrap()
            .unwrap();
        assert!(
            !peer.blackhole.load(Ordering::SeqCst),
            "a new IKE_SA_INIT ended it"
        );
        let mut first = timeout(STEP, relayed).await.unwrap().unwrap();
        assert!(first.rx.recv().await.is_none());
        assert!(first.tx.send(Bytes::from_static(&[0x45])).await.is_err());
        let first_log = timeout(STEP, first_lns).await.unwrap().unwrap();
        assert!(first_log.ipv4 > 3, "{first_log:?}");
        client.shutdown().await;
        server.shutdown().await;
        let mut reconnects = 0;
        while let Ok(e) = events.try_recv() {
            if matches!(
                e,
                SessionEvent::StateChanged(SessionState::Reconnecting { .. })
            ) {
                reconnects += 1;
            }
        }
        assert_eq!(reconnects, 1);

        let client =
            NetStack::spawn(vpn_netstack::NetStackConfig::from_tunnel(&again), second).unwrap();
        let FarSide {
            stack: server,
            lns: second_lns,
            ..
        } = far_side(&again, ready.recv().await.unwrap());
        timeout(STEP, async {
            udp_echo(&client, &server, 1400 - 28).await;
            tcp_echo(&client, &server).await;
        })
        .await
        .expect("UDP and TCP through the second generation");

        timeout(STEP, session.disconnect()).await.unwrap().unwrap();
        let log = timeout(STEP, second_lns).await.unwrap().unwrap();
        assert_eq!(log.control, [message::CDN, message::STOP_CCN]);
        client.shutdown().await;
        server.shutdown().await;
        stop.send(()).unwrap();
        let gw = gateway.await.unwrap();
        assert_eq!(gw.init_count, 2, "one IKE SA per generation");
        assert_eq!(gw.deletes, 1, "the second IKE SA was deleted on disconnect");
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_without_nat_detection_fails_closed_with_unsupported() {
        let ca = TestCa::new("l2tp engine ca");
        let nat = "L2TP/IPsec without NAT detection";

        // One attempt, as a one-shot connect makes.
        let (addr, gateway, stop, _peer) =
            serve_l2tp(Gateway::new(l2tp_peer::behaviour(Path::Undetected), &ca)).await;
        let (auth, _) = eap_tls::repeatable(true);
        let cancel = CancellationToken::new();
        let (events, _events) = mpsc::channel(64);
        let ctx = EngineContext {
            cancel: cancel.clone(),
            legacy: vpn_core::LegacyReporter::new(events.clone()),
            events,
            packet_capacity: 64,
            deadline: vpn_core::ConnectDeadline::new(Duration::from_secs(15), Duration::ZERO),
            prompter: None,
        };
        let result = L2tpEngine::new(peer_config(addr, &ca, auth))
            .unwrap()
            .connect(ctx)
            .await;
        assert!(
            matches!(result, Err(VpnError::Unsupported(why)) if why == nat),
            "{:?}",
            result.err()
        );
        stop.send(()).unwrap();
        let gw = gateway.await.unwrap();
        assert_eq!(gw.init_count, 3, "every IKE_SA_INIT try of the attempt");
        assert!(!gw.established);

        // A managed session retries under its default policy, and fails the same way.
        let (addr, gateway, stop, _peer) =
            serve_l2tp(Gateway::new(l2tp_peer::behaviour(Path::Undetected), &ca)).await;
        let (auth, _) = eap_tls::repeatable(true);
        let engine = L2tpEngine::new_rebinding(peer_config(addr, &ca, auth)).unwrap();
        let (tx, _generations) = mpsc::unbounded_channel();
        let result = TunnelSession::connect_managed(
            Arc::new(engine),
            SessionOptions::default(),
            Arc::new(Generations(tx)),
        )
        .await;
        assert!(
            matches!(result, Err(VpnError::Unsupported(why)) if why == nat),
            "{:?}",
            result.err()
        );
        stop.send(()).unwrap();
        let gw = gateway.await.unwrap();
        assert_eq!(gw.init_count, 9, "three attempts of three tries");
        assert!(!gw.established);
    }
}

#[test]
fn ppp_mschapv2_needs_its_opt_in_and_hides_the_credentials() {
    let secret = "a-ppp-password";
    let credentials =
        vpn_l2tp::ChapCredentials::new("ppp-user".into(), &secret.to_owned().into()).unwrap();
    let mut config = L2tpConfig {
        ppp: credentials.into(),
        ..l2tp_config()
    };
    let refused = config.validate().unwrap_err().to_string();
    assert!(refused.contains("ppp-mschapv2"), "{refused}");
    config.ipsec.security = config
        .ipsec
        .security
        .allow(vpn_core::LegacyMechanism::PppMschapv2);
    config.validate().unwrap();
    let shown = format!("{config:?}");
    assert!(
        shown.contains("ppp-user") && !shown.contains(secret),
        "{shown}"
    );
    // The policy of an L2TP connection does not leak into a plain IKEv2 one.
    assert!(config.ipsec.validate().is_err());
}

#[test]
fn ikev1_needs_its_own_opt_in_and_a_pre_shared_key() {
    let with = |mechanisms: &[LegacyMechanism], psk: bool| {
        let mut config = l2tp_config();
        config.ike_version = IkeVersion::V1;
        config.ipsec.security = mechanisms
            .iter()
            .fold(SecurityPolicy::STRICT, |p, m| p.allow(*m));
        if psk {
            config.ipsec.psk = Some(IkePresharedKey::new("not-a-real-shared-key".into()));
            config.ipsec.eap_password = None;
            config.ipsec.eap_identity.clear();
        }
        config.validate()
    };
    let (v1, psk) = (LegacyMechanism::IkeV1, LegacyMechanism::IkePresharedKey);
    with(&[v1, psk], true).unwrap();
    for (mechanisms, key, reason) in [
        (&[][..], true, "ike-preshared-key"),
        (&[psk][..], true, "ikev1"),
        (&[v1][..], true, "ike-preshared-key"),
        (&[v1][..], false, "set psk"),
    ] {
        assert!(
            matches!(with(mechanisms, key), Err(VpnError::Config(m)) if m.contains(reason)),
            "{mechanisms:?}"
        );
    }
    assert_eq!(
        l2tp_config().ike_version,
        IkeVersion::V2,
        "never by default"
    );
}
