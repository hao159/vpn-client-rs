//! Real IKE_SA_INIT and IKE_AUTH messages exchanged in memory. The test
//! responder shares code with the client and is not an independent gateway.

use super::*;
use crate::handshake::transport::{ReviewTransport, Step};
use crate::wire::id_type;
use std::net::SocketAddrV4;

pub(super) const LOCAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 4), 45020);
pub(super) const GW: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 4500);
pub(super) const MODE: u16 = 16391;

#[derive(Clone, Copy)]
pub(super) enum Reply {
    Confirm,
    Decline,
    OtherPort,
    /// Confirm, but keep the configuration reply with its virtual address.
    WithAddress,
    /// Confirm the flow under the addresses the gateway sees behind translators.
    Translated,
}

pub(super) fn udp(ip: Ipv4Addr, port: u16) -> TrafficSelector {
    TrafficSelector {
        ip_protocol: 17,
        start_port: port,
        end_port: port,
        start: ip.into(),
        end: ip.into(),
    }
}

impl Reply {
    // Choose independent fixed traffic selectors; do not echo the client's offer.
    pub(super) fn select(self, payloads: &mut Vec<Payload>) {
        let keep_cp = matches!(self, Self::WithAddress);
        payloads.retain(|p| match p {
            Payload::Cp(_) => keep_cp,
            Payload::TsI(_) | Payload::TsR(_) => false,
            _ => true,
        });
        if !matches!(self, Self::Decline) {
            payloads.push(Payload::Notify(Notify::new(MODE, vec![])));
        }
        let port = if matches!(self, Self::OtherPort) {
            1702
        } else {
            1701
        };
        let (client, gateway) = match self {
            Self::Translated => ([203, 0, 113, 9].into(), [10, 9, 8, 7].into()),
            _ => (*LOCAL.ip(), *GW.ip()),
        };
        payloads.push(Payload::TsI(vec![udp(client, LOCAL.port())]));
        payloads.push(Payload::TsR(vec![udp(gateway, port)]));
    }
}

pub(super) fn pair(b: Behaviour) -> (AuthSession, Gateway) {
    let ca = TestCa::new("temporary transport review");
    let mut peer = Gateway::new(b, &ca);
    let mut cfg = config(GW.into(), ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    let rng = SystemRandom::new();
    let mut init = InitExchange::new(GW.into(), &rng).unwrap();
    let response = peer.handle(init.request()).pop().unwrap();
    let InitEvent::Reply(reply) = init.on_message(&response, &rng) else {
        panic!("expected completed IKE_SA_INIT");
    };
    let auth = AuthSession::new(
        init.complete(reply).unwrap(),
        &cfg,
        ca.trust(),
        GatewayId::parse(GATEWAY).unwrap(),
        UnixTime::now(),
        &rng,
        ClientAuth::password(IDENTITY, &SecretString::from(PASSWORD), None),
    )
    .unwrap();
    (auth, peer)
}

// Decrypt the first request on the responder side and check the ordered prefix
// separately from the four payloads that choose the child SA.
pub(super) fn child_offer(peer: &Gateway, request: &[u8]) -> Vec<Payload> {
    let (h, payloads) = peer.sa.as_ref().unwrap().crypto.open(request).unwrap();
    assert_eq!(h.message_id, 1);
    assert_eq!(h.exchange, exchange::IKE_AUTH);
    assert_eq!(h.flags, flags::INITIATOR);
    assert_eq!(
        payloads[0],
        Payload::IdI(Identification::new(
            id_type::RFC822_ADDR,
            IDENTITY.as_bytes().to_vec()
        ))
    );
    assert_eq!(
        payloads[1],
        Payload::IdR(GatewayId::parse(GATEWAY).unwrap().idr())
    );
    assert_eq!(
        payloads[2],
        Payload::Notify(Notify::new(notify::INITIAL_CONTACT, vec![]))
    );
    let tail = match &payloads[3] {
        Payload::CertReq {
            encoding: CERT_X509_SIGNATURE,
            data,
        } if !data.is_empty() => 4,
        _ => 3,
    };
    assert_eq!(payloads.len(), tail + 4);
    payloads[tail..].to_vec()
}

#[test]
fn default_request_keeps_virtual_address_dns_wildcards_and_suite_policy() {
    {
        let (mut auth, peer) = pair(Behaviour::default());
        let request = auth.first_request().unwrap();
        let child = child_offer(&peer, &request);
        assert_eq!(
            child,
            [
                Payload::Cp(Configuration {
                    cfg_type: cfg::REQUEST,
                    attributes: vec![
                        (cfg::INTERNAL_IP4_ADDRESS, vec![]),
                        (cfg::INTERNAL_IP4_NETMASK, vec![]),
                        (cfg::INTERNAL_IP4_DNS, vec![]),
                        (cfg::INTERNAL_IP4_SUBNET, vec![]),
                    ],
                }),
                Payload::Sa(proposal::esp_offer(auth.inbound_spi)),
                Payload::TsI(vec![crate::testing::any_ipv4()]),
                Payload::TsR(vec![crate::testing::any_ipv4()]),
            ]
        );
    }
}

#[test]
fn review_opt_in_needs_a_fresh_session_and_the_init_destination() {
    let (mut tunnel, _) = pair(Behaviour::default());
    tunnel.first_request().unwrap();
    assert!(ReviewTransport::start(tunnel, LOCAL, GW).is_err());
    let (fresh, _) = pair(Behaviour::default());
    let other = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), GW.port());
    assert!(ReviewTransport::start(fresh, LOCAL, other).is_err());
}

fn cleanup(client: ReviewTransport, gateway: &mut Gateway) {
    let Some(mut owner) = client.into_cleanup() else {
        return;
    };
    let sa = owner.context();
    let header = Header {
        spi_i: sa.spi_i,
        spi_r: sa.spi_r,
        exchange: exchange::INFORMATIONAL,
        flags: flags::INITIATOR,
        message_id: *sa.next_request_id,
    };
    let msg = sa
        .crypto
        .seal(
            &header,
            &[Payload::Delete(Delete {
                protocol: protocol::IKE,
                spis: vec![],
            })],
        )
        .unwrap();
    let response = gateway.handle(&msg).pop().unwrap();
    let (reply, payloads) = sa.crypto.open(&response).unwrap();
    assert_eq!(
        reply,
        Header {
            flags: flags::RESPONSE,
            ..header
        }
    );
    assert!(payloads.is_empty());
}

fn negotiate(b: Behaviour) -> (Result<ReviewTransport, Failure>, Gateway) {
    let (auth, mut peer) = pair(b);
    let spi = auth.inbound_spi;
    let (mut review, mut request) = ReviewTransport::start(auth, LOCAL, GW).unwrap();
    assert_eq!(
        child_offer(&peer, &request),
        [
            Payload::Notify(Notify::new(MODE, vec![])),
            Payload::Sa(proposal::esp_offer(spi)),
            Payload::TsI(vec![udp(*LOCAL.ip(), LOCAL.port())]),
            Payload::TsR(vec![udp(*GW.ip(), 1701)]),
        ]
    );
    for _ in 0..8 {
        let response = peer.handle(&request).pop().unwrap();
        match review.receive(&response) {
            Ok(Step::Ignore) => panic!("expected a single unfragmented response"),
            Ok(Step::Send(next)) => request = next,
            Ok(Step::Confirmed) => {
                assert_eq!(review.agreement().unwrap().inbound_spi, spi);
                assert!(matches!(review.receive(&response), Ok(Step::Ignore)));
                return (Ok(review), peer);
            }
            Err(failure) => {
                assert!(matches!(review.receive(&response), Ok(Step::Ignore)));
                cleanup(review, &mut peer);
                return (Err(failure), peer);
            }
        }
    }
    panic!("the local fixture did not finish within eight messages");
}

#[test]
fn transport_confirmed_after_the_same_certificate_eap_and_final_auth_gates() {
    for identity in [false, true] {
        let (result, peer) = negotiate(Behaviour {
            transport: Some(Reply::Confirm),
            eap_identity_round: identity,
            ..Default::default()
        });
        let review = result.unwrap();
        let agreement = review.agreement().unwrap();
        assert_eq!(agreement.local, LOCAL);
        assert_eq!(agreement.peer, SocketAddrV4::new(*GW.ip(), 1701));
        assert_eq!(agreement.esp.cipher, Cipher::Gcm { key_len: 32 });
        assert_eq!(agreement.esp.peer_spi, [0xc1, 0xc2, 0xc3, 0xc4]);
        assert_eq!(peer.verdict_requests, 1);
        assert_eq!(peer.eap_seen_unauthenticated, 0);
    }
}

#[test]
fn wrong_responder_identity_does_not_start_eap_or_cleanup() {
    let (result, peer) = negotiate(Behaviour {
        transport: Some(Reply::Confirm),
        misname_first_auth: true,
        ..Default::default()
    });
    assert!(matches!(result, Err(Failure::Unauthenticated(_))));
    assert_eq!(peer.verdict_requests, 0);
    assert_eq!(peer.eap_seen_unauthenticated, 0);
    assert_eq!(peer.deletes, 0);
}

#[test]
fn authenticated_child_refusal_or_missing_final_auth_ends_in_one_ike_delete() {
    for (reply, omit, why) in [
        (Reply::Decline, false, "Mode"),
        (Reply::OtherPort, false, "Selectors"),
        (Reply::Confirm, true, "Authentication"),
    ] {
        let (result, peer) = negotiate(Behaviour {
            transport: Some(reply),
            final_without_auth: omit,
            ..Default::default()
        });
        assert!(matches!(result, Err(Failure::Final(VpnError::Rejected(s))) if s.contains(why)));
        assert_eq!(peer.deletes, 1);
        assert_eq!(peer.init_count, 1);
    }
}

mod control;
