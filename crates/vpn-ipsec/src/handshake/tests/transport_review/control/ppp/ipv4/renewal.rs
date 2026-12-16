//! Disposable responder: use its own SK_d, KE and new child, never the
//! client's derived keys. Memory tests plus an isolated UDP loopback.
use super::*;
use crate::esp::{EspSa, l2tp::responder};
use crate::handshake::tests::{
    Gateway as IkeGateway,
    transport_review::{GW, LOCAL as OUTER, udp},
};
use crate::keys::DhGroup;
use crate::proposal::IkeSuite;
use crate::rekey::{self, Request};
use crate::wire::{Delete, Header, Notify, Payload, exchange, flags, protocol, transform_type};
use ring::rand::SystemRandom;

const OLD_PEER: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];

fn answer(gateway: &mut IkeGateway, request: &[u8]) -> (Header, Vec<Payload>, Transport) {
    let sa = gateway.sa.as_mut().unwrap();
    let (header, payloads) = sa.crypto.open(request).unwrap();
    assert_eq!(header.exchange, exchange::CREATE_CHILD_SA);
    assert_eq!(header.flags, flags::INITIATOR);
    let mode = Payload::Notify(Notify::new(16391, vec![]));
    assert!(payloads.contains(&mode));
    let Request::Child(child) = rekey::parse(&payloads).unwrap() else {
        panic!("expected child renewal");
    };
    assert_eq!(child.spi.as_slice(), sa.child_spi_i.as_ref().unwrap());
    assert_eq!(child.tsi, [udp(*OUTER.ip(), OUTER.port())]);
    assert_eq!(child.tsr, [udp(*GW.ip(), 1701)]);
    assert_eq!(child.proposals.len(), 1);
    let group = DhGroup::from_id(child.ke.as_ref().unwrap().group).unwrap();
    let ctx = rekey::Context {
        suite: IkeSuite {
            cipher: sa.cipher,
            prf: sa.prf,
            group,
        },
        sk_d: &sa.keys.sk_d,
        compat: false,
    };
    let (mut response, new) = rekey::answer_child(
        &child,
        ctx,
        sa.cipher,
        |spi| spi == OLD_PEER || spi == child.spi,
        &SystemRandom::new(),
    )
    .unwrap();
    assert_ne!(new.outbound_spi, child.spi);
    assert_ne!(new.inbound_spi, OLD_PEER);
    assert!(response.iter().any(|p| matches!(p, Payload::Ke { .. })));
    response.push(mode);
    (
        Header {
            flags: flags::RESPONSE,
            ..header
        },
        response,
        responder(EspSa::new(&new).unwrap()),
    )
}

fn deletion(gateway: &mut IkeGateway, request: &[u8], response_spi: [u8; 4]) -> Vec<u8> {
    let sa = gateway.sa.as_mut().unwrap();
    let (header, payloads) = sa.crypto.open(request).unwrap();
    assert_eq!(header.exchange, exchange::INFORMATIONAL);
    assert_eq!(header.flags, flags::INITIATOR);
    assert_eq!(
        payloads,
        [Payload::Delete(Delete {
            protocol: protocol::ESP,
            spis: vec![sa.child_spi_i.clone().unwrap()],
        })]
    );
    sa.crypto
        .seal(
            &Header {
                flags: flags::RESPONSE,
                ..header
            },
            &[Payload::Delete(Delete {
                protocol: protocol::ESP,
                spis: vec![response_spi.to_vec()],
            })],
        )
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn protected_child_rotation_and_delete_resume_only_on_fresh_keys() {
    let (mut review, mut gateway, mut old) = confirmed();
    let mut link = established(&mut review, &mut old);
    let outgoing = datagram(LOCAL, REMOTE, 40);
    let incoming = datagram(REMOTE, LOCAL, 40);
    let first = link.send(&outgoing).unwrap().unwrap();
    assert_eq!(&open(&mut old, &first)[4..], &outgoing);
    let delayed = from_remote(&mut old, &incoming);

    let (mut rotation, request) = link.renew().unwrap();
    let (header, reply, mut new) = answer(&mut gateway, &request);
    assert!(!rotation.complete());
    advance(Duration::from_secs(1)).await;
    assert_eq!(rotation.tick().unwrap().unwrap(), request);
    let sa = gateway.sa.as_mut().unwrap();
    let unrelated = sa
        .crypto
        .seal(
            &Header {
                message_id: header.message_id + 1,
                ..header
            },
            &reply,
        )
        .unwrap();
    assert!(rotation.receive(&unrelated).unwrap().is_none());
    assert!(rotation.receive(&delayed).unwrap().is_none());
    let response = sa.crypto.seal(&header, &reply).unwrap();
    let remove = rotation.receive(&response).unwrap().unwrap();
    assert!(rotation.receive(&response).unwrap().is_none());
    assert!(!rotation.complete());
    advance(Duration::from_secs(1)).await;
    assert_eq!(rotation.tick().unwrap().unwrap(), remove);
    let acked = deletion(&mut gateway, &remove, OLD_PEER);
    assert!(rotation.receive(&acked).unwrap().is_none());
    assert!(rotation.complete());
    let mut link = rotation.resume().unwrap();
    assert_eq!(link.mtu(), 1024);
    let next = link.send(&outgoing).unwrap().unwrap();
    assert_ne!(&next[..4], &first[..4]);
    assert_eq!(&next[4..8], &1u32.to_be_bytes());
    assert!(old.open(&next).unwrap().is_none());
    assert_eq!(&open(&mut new, &next)[4..], &outgoing);
    assert!(matches!(link.receive(&delayed), Ok(Received::Dropped)));
    let inbound = from_remote(&mut new, &incoming);
    assert!(matches!(link.receive(&inbound), Ok(Received::Packet(ip)) if *ip == incoming));
    assert!(matches!(link.receive(&inbound), Ok(Received::Dropped)));
    let stop = link.stop().unwrap();
    assert_eq!(&new.open(&stop).unwrap().unwrap()[18..20], &[0, 4]);
    assert!(matches!(
        link.receive(&new.seal(&ack(2, 5)).unwrap()),
        Ok(Received::Dropped)
    ));
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[test]
fn reject_mode_or_selector_change_non_pfs_reused_spi_and_incorrect_delete() {
    for variant in 0..5 {
        let (mut review, mut gateway, mut old) = confirmed();
        let link = established(&mut review, &mut old);
        let (mut rotation, request) = link.renew().unwrap();
        let (header, mut reply, _) = answer(&mut gateway, &request);
        let sa = gateway.sa.as_mut().unwrap();
        let valid = sa.crypto.seal(&header, &reply).unwrap();
        match variant {
            0 => reply.retain(|p| !matches!(p, Payload::Notify(_))),
            1 => {
                for p in &mut reply {
                    if let Payload::TsR(ts) = p {
                        *ts = vec![udp(*GW.ip(), 1702)];
                    }
                }
            }
            2 => {
                for p in &mut reply {
                    if let Payload::Sa(proposals) = p {
                        proposals[0]
                            .transforms
                            .retain(|t| t.kind != transform_type::KE);
                    }
                }
            }
            3 => {
                for p in &mut reply {
                    if let Payload::Sa(proposals) = p {
                        proposals[0].spi = OLD_PEER.to_vec();
                    }
                }
            }
            _ => {}
        }
        let bad = if variant == 4 {
            let request = rotation.receive(&valid).unwrap().unwrap();
            deletion(&mut gateway, &request, [1, 2, 3, 4])
        } else {
            sa.crypto.seal(&header, &reply).unwrap()
        };
        assert!(matches!(rotation.receive(&bad), Err(VpnError::Rejected(_))));
        assert!(!rotation.complete());
        assert!(rotation.receive(&valid).unwrap().is_none());
        assert!(rotation.tick().unwrap().is_none());
        assert!(rotation.resume().is_err());
        cleanup(review, &mut gateway);
        assert_eq!(gateway.deletes, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn rotation_cannot_extend_deadline_or_reuse_the_one_shot_slot() {
    for complete in [true, false] {
        let (mut review, mut gateway, mut old) = confirmed();
        let link = established(&mut review, &mut old);
        let (mut rotation, request) = link.renew().unwrap();
        let (header, reply, _) = answer(&mut gateway, &request);
        let response = gateway
            .sa
            .as_mut()
            .unwrap()
            .crypto
            .seal(&header, &reply)
            .unwrap();
        let remove = rotation.receive(&response).unwrap().unwrap();
        let acked = deletion(&mut gateway, &remove, OLD_PEER);
        if complete {
            rotation.receive(&acked).unwrap();
            let link = rotation.resume().unwrap();
            assert!(link.renew().is_err());
        } else {
            advance(Duration::from_secs(30)).await;
            assert!(matches!(
                rotation.receive(&acked),
                Err(VpnError::Timeout { .. })
            ));
            assert!(rotation.resume().is_err());
        }
        cleanup(review, &mut gateway);
        assert_eq!(gateway.deletes, 1);
    }
}

// Exercise the actual UDP framing around the existing strict state machine.
// The responder and IKE setup are synthetic; no stock gateway claim here.
#[tokio::test]
async fn pfs_rekey_socket_retries_exact_marked_request_and_ignores_stale_esp() {
    use crate::{
        exchange::{Exchanger, NON_ESP_MARKER},
        handshake::transport::socket::data,
    };
    use vpn_core::ConnectDeadline;
    let (mut review, mut gateway, mut old) = confirmed();
    let link = established(&mut review, &mut old);
    let incoming = datagram(REMOTE, LOCAL, 40);
    let delayed = from_remote(&mut old, &incoming);
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ex = Exchanger::connect(
        peer.local_addr().unwrap(),
        ConnectDeadline::new(Duration::from_secs(6), Duration::ZERO),
    )
    .await
    .unwrap();
    peer.connect(ex.local_addr().unwrap()).await.unwrap();
    let responder = async {
        let mut buf = [0; 4096];
        let n = peer.recv(&mut buf).await.unwrap();
        let request = buf[..n].to_vec();
        let (header, reply, new) =
            answer(&mut gateway, request.strip_prefix(&NON_ESP_MARKER).unwrap());
        peer.send(&delayed).await.unwrap();
        // First request is lost. Retransmit the same marked ciphertext, not
        // another IKE message or an ESP payload using a new sequence number.
        let n = peer.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], request);
        let response = gateway
            .sa
            .as_mut()
            .unwrap()
            .crypto
            .seal(&header, &reply)
            .unwrap();
        peer.send(&[NON_ESP_MARKER.as_slice(), &response].concat())
            .await
            .unwrap();
        let n = peer.recv(&mut buf).await.unwrap();
        let ack = deletion(
            &mut gateway,
            buf[..n].strip_prefix(&NON_ESP_MARKER).unwrap(),
            OLD_PEER,
        );
        peer.send(&[NON_ESP_MARKER.as_slice(), &ack].concat())
            .await
            .unwrap();
        new
    };
    let (result, mut new) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(data::renew(&ex, link), responder)
    })
    .await
    .unwrap();
    let mut link = result.unwrap();
    assert!(matches!(link.receive(&delayed), Ok(Received::Dropped)));
    let fresh = from_remote(&mut new, &incoming);
    assert!(matches!(link.receive(&fresh), Ok(Received::Packet(ip)) if *ip == incoming));
    let outgoing = datagram(LOCAL, REMOTE, 40);
    let next = link.send(&outgoing).unwrap().unwrap();
    assert!(old.open(&next).unwrap().is_none());
    assert_eq!(&open(&mut new, &next)[4..], &outgoing);
    drop(link);
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}
