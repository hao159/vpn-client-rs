//! No plaintext shortcut: the LNS opens or seals every L2TP frame on the
//! responder ESP association derived during this very IKE handshake.
use super::{ICRP, IDS, ReviewTransport, SCCRP, Transport, ack, cleanup, confirmed};
use crate::handshake::transport::control::ppp::Ppp;
use std::time::Duration;
use tokio::time::advance;
use vpn_core::VpnError;
use vpn_l2tp::{EapTls, EspTransport, Gateway, Phase};

#[path = "../../../../../../vpn-l2tp/tests/common/eap_tls.rs"]
mod peer;

const ADDRESS: &[u8] = &[0x80, 0x21, 1, 9, 0, 10, 3, 6, 192, 0, 2, 1];

fn start<'a>(review: &'a mut ReviewTransport, peer: &mut Transport, auth: EapTls) -> Ppp<'a> {
    start_with_ack(review, peer, auth, true)
}

fn start_with_ack<'a>(
    review: &'a mut ReviewTransport,
    peer: &mut Transport,
    auth: EapTls,
    acknowledge: bool,
) -> Ppp<'a> {
    let (mut call, first) = review.start_call(IDS, 1, 1500).unwrap();
    assert!(peer.open(&first).unwrap().is_some());
    for reply in [SCCRP, ack(1, 2).as_slice(), ICRP] {
        let inbound = peer.seal(reply).unwrap();
        if let Some(response) = call.receive(&inbound).unwrap() {
            assert!(peer.open(&response).unwrap().is_some());
        }
    }
    if acknowledge {
        let packet = peer.seal(&ack(2, 4)).unwrap();
        assert!(call.receive(&packet).unwrap().is_none());
    }
    let (mut setup, lcp) = call.into_ppp(auth).unwrap();
    // One outbound sequence space: SCCRQ/SCCCN/ICRQ/ICCN followed by LCP.
    assert_eq!(&lcp[4..8], &5u32.to_be_bytes());
    assert_eq!(open(peer, &lcp), [255, 3, 0xc0, 0x21, 1, 1, 0, 4]);
    setup.sent().unwrap();
    setup
}

fn open(peer: &mut Transport, datagram: &[u8]) -> Vec<u8> {
    let frame = peer.open(datagram).unwrap().unwrap();
    assert_eq!(&frame[..6], &[0, 2, 0, 5, 0, 7]);
    frame[6..].to_vec()
}

fn exchange(
    setup: &mut Ppp<'_>,
    peer: &mut Transport,
    ppp: &[u8],
) -> Result<Option<Vec<u8>>, VpnError> {
    let incoming = peer
        .seal(&[&[0, 2, 0x12, 0x34, 0, 0x56][..], ppp].concat())
        .unwrap();
    let Some(packet) = setup.receive(&incoming)? else {
        return Ok(None);
    };
    let response = open(peer, &packet);
    setup.sent()?;
    Ok(Some(response))
}

fn negotiate_tls(
    setup: &mut Ppp<'_>,
    peer: &mut Transport,
    tls: &mut rustls::ServerConnection,
) -> Result<u8, VpnError> {
    let request = [0xc0, 0x21, 1, 8, 0, 12, 1, 4, 4, 0, 3, 4, 0xc2, 0x27];
    let lcp = exchange(setup, peer, &request)?.unwrap();
    assert_eq!(&lcp[..5], &[255, 3, 0xc0, 0x21, 2]);
    assert!(exchange(setup, peer, &[0xc0, 0x21, 2, 1, 0, 4])?.is_none());
    assert!(exchange(setup, peer, ADDRESS)?.is_none());
    let identity = exchange(setup, peer, &[0xc2, 0x27, 1, 1, 0, 5, 1])?.unwrap();
    assert_eq!(&identity[9..], b"anonymous");
    peer::handshake(tls, |eap| {
        let response = exchange(setup, peer, &[&[0xc2, 0x27][..], eap].concat())?.unwrap();
        assert_eq!(&response[..6], &[255, 3, 0xc2, 0x27, 2, eap[1]]);
        Ok(response[4..].to_vec())
    })
}

fn pending_ack<'a>(
    review: &'a mut ReviewTransport,
    peer: &mut Transport,
    acknowledge: bool,
) -> (Ppp<'a>, Vec<u8>) {
    let (auth, mut tls) = peer::identities(true);
    let leaf = auth.chain[0].clone();
    let mut setup = start_with_ack(review, peer, auth, acknowledge);
    let id = negotiate_tls(&mut setup, peer, &mut tls).unwrap();
    assert_eq!(tls.peer_certificates().unwrap()[0], leaf);
    assert!(exchange(&mut setup, peer, ADDRESS).unwrap().is_none());
    assert!(!setup.complete());
    let initial = exchange(&mut setup, peer, &[0xc2, 0x27, 3, id, 0, 4])
        .unwrap()
        .unwrap();
    assert_eq!(initial, vpn_l2tp::Ipcp::start(1).1);
    let suggestion = [0x80, 0x21, 3, 1, 0, 10, 3, 6, 192, 0, 2, 2];
    let mut request = exchange(&mut setup, peer, &suggestion).unwrap().unwrap();
    request[4] = 2;
    assert!(exchange(&mut setup, peer, &request).unwrap().is_none());
    assert!(!setup.complete());
    let frame = [&[0, 2, 0x12, 0x34, 0, 0x56][..], ADDRESS].concat();
    let last = setup.receive(&peer.seal(&frame).unwrap()).unwrap().unwrap();
    assert!(!setup.complete());
    (setup, last)
}

#[test]
fn first_child_through_mutual_tls_ipcp_and_protected_teardown() {
    for submit_last_ack in [true, false] {
        let (mut review, mut gateway, mut peer) = confirmed();
        let (mut setup, last) = pending_ack(&mut review, &mut peer, true);
        if submit_last_ack {
            assert_eq!(open(&mut peer, &last)[4], 2);
            setup.sent().unwrap();
            assert!(setup.complete());
            let (link, mut control, stop) = setup.finish_and_stop().unwrap();
            assert_eq!(link.local.octets(), [192, 0, 2, 2]);
            assert_eq!(link.remote.octets(), [192, 0, 2, 1]);
            assert_eq!(link.peer_mru, 1024);
            assert_eq!(&peer.open(&stop).unwrap().unwrap()[18..20], &[0, 4]);
            let done = peer.seal(&ack(2, 5)).unwrap();
            assert!(control.receive(&done).unwrap().is_none());
            assert_eq!(control.phase(), Phase::Closed);
        } else {
            assert!(matches!(
                setup.finish_and_stop(),
                Err(VpnError::Handshake(_))
            ));
        }
        cleanup(review, &mut gateway);
        assert_eq!(gateway.deletes, 1);
    }
}

#[test]
fn authenticated_ipsec_does_not_replace_independent_ppp_identity_checks() {
    for mutual in [false, true] {
        let (mut review, mut gateway, mut peer) = confirmed();
        let (mut auth, mut tls) = peer::identities(mutual);
        if mutual {
            auth.server.name = "wrong.test".into();
        }
        let mut setup = start(&mut review, &mut peer, auth);
        assert!(matches!(
            negotiate_tls(&mut setup, &mut peer, &mut tls),
            Err(VpnError::Rejected(_))
        ));
        assert!(!setup.complete());
        assert!(matches!(setup.tick(), Err(VpnError::SessionClosed)));
        cleanup(review, &mut gateway);
        assert_eq!(gateway.deletes, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn ppp_cannot_renew_the_parent_deadline_or_reset_esp() {
    let (mut review, mut gateway, mut peer) = confirmed();
    advance(Duration::from_secs(26)).await;
    let mut setup = start(&mut review, &mut peer, peer::identities(true).0);
    assert!(setup.tick().unwrap().is_none());
    advance(Duration::from_secs(1)).await;
    let retry = setup.tick().unwrap().unwrap();
    assert_eq!(&retry[4..8], &6u32.to_be_bytes());
    assert_eq!(open(&mut peer, &retry), [255, 3, 0xc0, 0x21, 1, 1, 0, 4]);
    setup.sent().unwrap();
    advance(Duration::from_secs(3)).await;
    assert!(matches!(setup.tick(), Err(VpnError::Timeout { .. })));
    assert!(!setup.complete());
    assert!(review.start_call(IDS, 1, 1500).is_err());
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[cfg(feature = "l2tp-ipv4")]
mod ipv4;
