//! Main mode and quick mode up to the first ESP SA pair.

use super::*;

/// One attempt against `behaviour`, bounded by `limit`.
async fn attempt(behaviour: Behaviour, limit: u64) -> (Result<Established, VpnError>, Log) {
    attempt_with(behaviour, limit, |_| {}).await
}

async fn attempt_with(
    behaviour: Behaviour,
    limit: u64,
    adjust: fn(&mut IpsecConfig),
) -> (Result<Established, VpnError>, Log) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (log, _orders, task) = serve(socket, behaviour);
    let deadline = ConnectDeadline::new(Duration::from_secs(limit), Duration::ZERO);
    let ex = Exchanger::connect(addr, deadline).await.unwrap();
    let mut config = config(addr);
    adjust(&mut config);
    let legacy = reporter();
    let result = establish(&config, &ex, LOCAL_PORT, Lifetimes::default(), &legacy).await;
    // Lets the gateway read the last message.
    tokio::time::sleep(Duration::from_millis(1)).await;
    task.abort();
    let mut log = log.lock().unwrap().clone();
    log.reported = legacy.used();
    (result, log)
}

fn error(result: Result<Established, VpnError>) -> VpnError {
    result.err().expect("the attempt must fail")
}

#[tokio::test(start_paused = true)]
async fn every_offered_group_and_hash_establishes() {
    for (group, prf) in [
        (Group::Ecp256, Prf::HmacSha256),
        (Group::Ecp384, Prf::HmacSha384),
        (Group::Modp2048, Prf::HmacSha512),
    ] {
        let behaviour = Behaviour {
            group,
            prf,
            ..Behaviour::default()
        };
        let (result, log) = attempt(behaviour, 20).await;
        let up = result.unwrap_or_else(|e| panic!("{group:?}: {e}"));
        assert_eq!((log.main_modes, log.quick_modes, log.confirmed), (1, 1, 1));
        assert_eq!(up.sa.nat, Nat::default());
        assert!(up.sa.dpd);
        assert_eq!(up.flow.local.port(), LOCAL_PORT);
        assert_eq!(up.flow.remote.port(), L2TP_PORT);
    }
}

#[tokio::test(start_paused = true)]
async fn translation_on_both_sides_is_detected() {
    let behaviour = Behaviour {
        translated: true,
        ..Behaviour::default()
    };
    let (result, log) = attempt(behaviour, 20).await;
    let nat = result.expect("established").sa.nat;
    assert!(nat.local && nat.peer);
    assert_eq!(log.confirmed, 1);
}

#[tokio::test(start_paused = true)]
async fn a_path_that_loses_every_first_copy_still_establishes() {
    let behaviour = Behaviour {
        lossy: true,
        ..Behaviour::default()
    };
    let (result, log) = attempt(behaviour, 60).await;
    assert!(result.is_ok());
    assert_eq!(log.main_modes, 1);
}

#[tokio::test(start_paused = true)]
async fn a_gateway_with_another_key_is_never_accepted() {
    let behaviour = Behaviour {
        psk: "some-other-key",
        ..Behaviour::default()
    };
    let (result, log) = attempt(behaviour, 10).await;
    let e = error(result);
    assert!(
        matches!(&e, VpnError::Handshake(m) if m.contains("pre-shared key")),
        "{e:?}"
    );
    assert_eq!(log.quick_modes, 0, "nothing follows an unproven gateway");
    // It has our proof of the key all the same, to test guesses against.
    let used = [LegacyMechanism::IkePresharedKey, LegacyMechanism::IkeV1];
    assert_eq!(log.reported, used);
}

#[tokio::test(start_paused = true)]
async fn a_gateway_with_another_identity_is_rejected_by_name() {
    let behaviour = Behaviour {
        id: Identification::new(id_type::IPV4_ADDR, vec![192, 0, 2, 9]),
        ..Behaviour::default()
    };
    let (result, log) = attempt(behaviour, 10).await;
    let e = error(result);
    assert!(
        matches!(&e, VpnError::Rejected(m) if m.contains("192.0.2.9")),
        "{e:?}"
    );
    assert_eq!(log.quick_modes, 0);
}

#[tokio::test(start_paused = true)]
async fn weak_or_unoffered_selections_are_never_accepted() {
    fn set(t: &mut Transform, kind: u16, value: u64) {
        t.attributes
            .iter_mut()
            .filter(|(k, _)| *k == kind)
            .for_each(|a| a.1 = value);
    }
    let tampers: [fn(&mut Transform); 6] = [
        // 3DES, SHA-1, MD5, MODP-1024, RSA signatures instead of the key, XAuth.
        |t| set(t, attribute::ENCRYPTION, 5),
        |t| set(t, attribute::HASH, 2),
        |t| set(t, attribute::HASH, 1),
        |t| set(t, attribute::GROUP, 2),
        |t| set(t, attribute::AUTHENTICATION, 3),
        |t| set(t, attribute::AUTHENTICATION, 65_001),
    ];
    for (i, tamper_phase1) in tampers.into_iter().enumerate() {
        let behaviour = Behaviour {
            tamper_phase1,
            ..Behaviour::default()
        };
        let e = error(attempt(behaviour, 5).await.0);
        assert!(
            matches!(&e, VpnError::Handshake(m) if m.contains("no offered")),
            "{i}: {e:?}"
        );
    }
}

#[test]
fn the_offer_names_no_weak_algorithm() {
    let mode = MainMode::new(
        Parties {
            psk: IkePresharedKey::new(PSK.into()),
            idi: Identification::new(id_type::IPV4_ADDR, vec![192, 0, 2, 1]),
            gateway_id: GatewayId::parse(GATEWAY_NAME).unwrap(),
            local: "192.0.2.1:4500".parse().unwrap(),
            gateway: "192.0.2.2:4500".parse().unwrap(),
            lifetimes: Lifetimes::default(),
        },
        &SystemRandom::new(),
    )
    .unwrap();
    let (_, first, body) = wire::decode(mode.request()).unwrap();
    let (payloads, _) = wire::decode_chain(first, body).unwrap();
    let sa = wire::decode_sa(wire::only(&payloads, payload::SA).unwrap()).unwrap();
    assert_eq!(sa.len(), 1);
    for t in &sa[0].transforms {
        assert_eq!(t.get(attribute::ENCRYPTION), Some(7), "AES-CBC only");
        assert!(matches!(t.get(attribute::HASH), Some(4..=6)), "SHA-2 only");
        assert!(matches!(t.get(attribute::GROUP), Some(14 | 19 | 20)));
        assert!(t.get(attribute::KEY_LENGTH) >= Some(128));
    }
}

#[tokio::test(start_paused = true)]
async fn a_gateway_without_nat_traversal_fails_with_the_reason() {
    let behaviour = Behaviour {
        nat_t: false,
        ..Behaviour::default()
    };
    let (result, log) = attempt(behaviour, 5).await;
    let e = error(result);
    assert_eq!(log.reported, [LegacyMechanism::IkeV1], "no proof was sent");
    assert!(
        matches!(&e, VpnError::Handshake(m) if m.contains("RFC 3947")),
        "{e:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn refused_or_changed_quick_modes_reject_the_connection() {
    for (quick, reason) in [
        (Quick::Refuse, "NO-PROPOSAL-CHOSEN"),
        (Quick::OtherFlow, "protected UDP flow"),
        (Quick::OurSpi, "our own SPI"),
        (Quick::KeyExchange, "key exchange nobody offered"),
    ] {
        let behaviour = Behaviour {
            quick,
            ..Behaviour::default()
        };
        let (result, log) = attempt(behaviour, 10).await;
        let e = error(result);
        assert!(
            matches!(&e, VpnError::Rejected(m) if m.contains(reason)),
            "{e:?}"
        );
        assert_eq!(log.deleted, [1], "the ISAKMP SA is not left behind");
    }
}

#[tokio::test(start_paused = true)]
async fn a_quick_mode_answer_with_a_wrong_hash_is_ignored() {
    let behaviour = Behaviour {
        quick: Quick::Forge,
        ..Behaviour::default()
    };
    let e = error(attempt(behaviour, 5).await.0);
    assert!(
        matches!(&e, VpnError::Handshake(m) if m.contains("authentication hash")),
        "{e:?}"
    );
}

/// racoon, and RouterOS after it, links the lifetime notify of `proposal-check=claim` to the
/// wrong payload when it also sends NAT-OA: the payload chain ends before the notify, which
/// the hash covers. The message is malformed, and is refused rather than guessed at.
#[tokio::test(start_paused = true)]
async fn a_lifetime_notify_outside_the_payload_chain_is_refused() {
    let e = error(attempt(quick(Quick::Mislinked), 5).await.0);
    assert!(
        matches!(&e, VpnError::Handshake(m) if m.contains("authentication hash")),
        "{e:?}"
    );
    // The same notify, linked properly.
    let up = attempt(quick(Quick::Claim), 5)
        .await
        .0
        .expect("established");
    assert_eq!(up.agreement.lifetime, Duration::from_secs(600));
}

fn quick(quick: Quick) -> Behaviour {
    Behaviour {
        quick,
        ..Behaviour::default()
    }
}

#[tokio::test(start_paused = true)]
async fn forged_key_exchange_messages_are_passed_over() {
    let behaviour = Behaviour {
        forge_key_exchange: true,
        ..Behaviour::default()
    };
    attempt(behaviour, 10)
        .await
        .0
        .expect("the genuine answer counts");
}

#[tokio::test(start_paused = true)]
async fn a_configured_client_identity_is_sent() {
    let (result, _) = attempt_with(Behaviour::default(), 10, |c| {
        c.eap_identity = "client@example.test".into();
    })
    .await;
    let id = result.expect("established").parties.idi;
    assert_eq!(id.id_type, id_type::RFC822_ADDR);
    assert_eq!(id.data, b"client@example.test");
}

#[test]
fn malformed_messages_never_decode_or_panic() {
    let sa = wire::encode_sa(&wire::Proposal {
        number: 1,
        protocol: 1,
        spi: vec![1, 2, 3, 4],
        transforms: vec![Transform {
            number: 1,
            id: 1,
            attributes: vec![(1, 7), (12, 86_400)],
        }],
    });
    let decoded = wire::decode_sa(&sa).unwrap();
    assert_eq!(wire::encode_sa(&decoded[0]), sa);
    let header = Header {
        cookie_i: [1; 8],
        cookie_r: [2; 8],
        exchange: exchange::MAIN,
        encrypted: false,
        message_id: 0,
    };
    let body = wire::encode_chain(&[Raw::new(payload::SA, sa.clone())]);
    let message = wire::encode(&header, payload::SA, &body);
    assert_eq!(wire::decode(&message).unwrap().0, header);
    let read = |m: &[u8]| {
        let (_, first, body) = wire::decode(m)?;
        let (payloads, _) = wire::decode_chain(first, body)?;
        for p in &payloads {
            let _ = wire::decode_sa(&p.body);
            let _ = phase1::decode_notify(&p.body);
            let _ = IsakmpSa::deleted(1, &p.body);
        }
        Ok::<_, wire::Malformed>(())
    };
    for end in 0..message.len() {
        assert!(read(&message[..end]).is_err(), "truncated at {end}");
    }
    for at in 0..message.len() {
        for value in [0, 1, 0x7f, 0x80, 0xff] {
            let mut changed = message.clone();
            changed[at] = value;
            let _ = read(&changed);
        }
    }
    for end in 0..sa.len() {
        assert!(wire::decode_sa(&sa[..end]).is_err(), "SA cut at {end}");
    }
}
