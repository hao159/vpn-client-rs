//! One throwaway IKE transcript from INIT through L2TP teardown. The peer
//! derives its own responder ESP state, not a key from the initiator or a
//! fixed-key test pair. The LNS speaks independent, fixed byte fixtures.
use super::*;
use crate::esp::l2tp::{ICRP, IDS, SCCRP, ack, responder};
use crate::esp::transport::Transport;
use tokio::time::advance;
use vpn_l2tp::{EspTransport, Phase as CallPhase};

fn confirmed() -> (ReviewTransport, Gateway, Transport) {
    let (result, mut gateway) = negotiate(Behaviour {
        transport: Some(Reply::Confirm),
        ..Default::default()
    });
    let peer = responder(gateway.esp.take().unwrap());
    (result.unwrap(), gateway, peer)
}

#[test]
fn missing_confirmation_and_reauthentication_cannot_install_a_child() {
    let (auth, _) = pair(Behaviour::default(), false);
    let (mut pending, _) = ReviewTransport::start(auth, LOCAL, GW).unwrap();
    assert!(matches!(
        pending.start_call(IDS, 1, 1500),
        Err(VpnError::Rejected(_))
    ));
    let (result, gateway) = negotiate(Behaviour {
        transport: Some(Reply::Confirm),
        auth_lifetime_first_sa: Some(5),
        ..Default::default()
    });
    assert!(
        matches!(result, Err(Failure::Final(VpnError::Rejected(message)))
        if message.contains("Reauthentication"))
    );
    assert_eq!(gateway.deletes, 1);
}

#[tokio::test(start_paused = true)]
async fn ike_child_protects_each_l2tp_flight_then_stops_before_ike_delete() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let mut call = {
        let (call, first) = review.start_call(IDS, 49, 10_000_000).unwrap();
        assert_eq!(&first[..8], &[0xc1, 0xc2, 0xc3, 0xc4, 0, 0, 0, 1]);
        let start = peer.open(&first).unwrap().unwrap();
        assert_eq!(&start[..12], &[0xc8, 2, 0, 70, 0, 0, 0, 0, 0, 0, 0, 0]);
        call
    };
    assert_eq!(call.phase(), CallPhase::WaitTunnel);
    for (reply, message, phase) in [
        (SCCRP, 3, CallPhase::WaitAck),
        (ack(1, 2).as_slice(), 10, CallPhase::WaitCall),
        (ICRP, 12, CallPhase::Ppp),
    ] {
        let inbound = peer.seal(reply).unwrap();
        let answer = call.receive(&inbound).unwrap().unwrap();
        let outbound = peer.open(&answer).unwrap().unwrap();
        assert_eq!(&outbound[18..20], &[0, message]);
        assert_eq!(call.phase(), phase);
        assert!(call.receive(&inbound).unwrap().is_none());
    }
    // ICCN is still outstanding until the protected ACK arrives.
    assert!(call.stop().is_err());
    let acked = peer.seal(&ack(2, 4)).unwrap();
    assert!(call.receive(&acked).unwrap().is_none());
    advance(Duration::from_secs(1)).await;
    assert!(call.tick().unwrap().is_none());
    let stop = call.stop().unwrap();
    assert_eq!(&peer.open(&stop).unwrap().unwrap()[18..20], &[0, 4]);
    assert!(
        call.receive(&peer.seal(&ack(2, 5)).unwrap())
            .unwrap()
            .is_none()
    );
    assert_eq!(call.phase(), CallPhase::Closed);
    assert!(matches!(call.tick(), Err(VpnError::SessionClosed)));
    assert!(review.agreement().is_none());
    assert!(review.start_call(IDS, 1, 1500).is_err());
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[tokio::test(start_paused = true)]
async fn retries_reseal_with_backoff_and_traffic_does_not_extend_the_deadline() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let (mut call, first) = review.start_call(IDS, 1, 1500).unwrap();
    let original = peer.open(&first).unwrap().unwrap();
    for (flight, delay) in [1, 2, 4, 8].into_iter().enumerate() {
        advance(Duration::from_millis(delay * 1_000 - 1)).await;
        assert!(call.tick().unwrap().is_none());
        assert!(call.receive(SCCRP).unwrap().is_none());
        advance(Duration::from_millis(1)).await;
        let retry = call.tick().unwrap().unwrap();
        assert_eq!(retry[7] as usize, flight + 2);
        assert_eq!(peer.open(&retry).unwrap().unwrap(), original);
        assert!(call.tick().unwrap().is_none());
    }
    let progress = peer.seal(SCCRP).unwrap();
    assert!(call.receive(&progress).unwrap().is_some());
    advance(Duration::from_secs(1)).await;
    let retried = call.tick().unwrap().unwrap();
    assert_eq!(&peer.open(&retried).unwrap().unwrap()[18..20], &[0, 3]);
    advance(Duration::from_secs(14)).await;
    let next = peer.seal(&ack(1, 2)).unwrap();
    assert!(matches!(call.receive(&next), Err(VpnError::Timeout { .. })));
    assert_eq!(call.phase(), CallPhase::Closed);
    assert!(matches!(call.tick(), Err(VpnError::SessionClosed)));
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[tokio::test(start_paused = true)]
async fn stale_confirmation_cannot_create_a_new_sequence_space() {
    let (mut review, mut gateway, _) = confirmed();
    advance(Duration::from_secs(30)).await;
    assert!(matches!(
        review.start_call(IDS, 1, 1500),
        Err(VpnError::Timeout { .. })
    ));
    assert!(matches!(
        review.start_call(IDS, 1, 1500),
        Err(VpnError::Rejected(_))
    ));
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[test]
fn calls_are_isolated_and_cancel_cannot_be_reversed() {
    let (mut a, mut gateway_a, mut peer_a) = confirmed();
    let (mut b, mut gateway_b, mut peer_b) = confirmed();
    let (mut call_a, _) = a.start_call(IDS, 1, 1500).unwrap();
    let (mut call_b, _) = b.start_call(IDS, 1, 1500).unwrap();
    let answer_a = peer_a.seal(SCCRP).unwrap();
    let answer_b = peer_b.seal(SCCRP).unwrap();
    assert!(call_a.receive(&answer_b).unwrap().is_none());
    assert!(call_b.receive(&answer_a).unwrap().is_none());
    assert_eq!(call_a.phase(), CallPhase::WaitTunnel);
    assert!(call_b.receive(&answer_b).unwrap().is_some());
    call_a.cancel();
    assert!(matches!(
        call_a.receive(&answer_a),
        Err(VpnError::SessionClosed)
    ));
    assert!(a.start_call(IDS, 1, 1500).is_err());
    call_b.cancel();
    cleanup(a, &mut gateway_a);
    cleanup(b, &mut gateway_b);
    assert_eq!((gateway_a.deletes, gateway_b.deletes), (1, 1));
}

#[test]
fn authenticated_l2tp_is_not_authenticated_ppp() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let (mut call, _) = review.start_call(IDS, 1, 1500).unwrap();
    for reply in [SCCRP, ack(1, 2).as_slice(), ICRP, ack(2, 4).as_slice()] {
        let inbound = peer.seal(reply).unwrap();
        call.receive(&inbound).unwrap();
    }
    assert_eq!(call.phase(), CallPhase::Ppp);
    let lcp = peer
        .seal(&[0, 2, 0x12, 0x34, 0, 0x56, 0xff, 3, 0xc0, 0x21, 1, 9, 0, 4])
        .unwrap();
    assert!(matches!(call.receive(&lcp), Err(VpnError::Unsupported(_))));
    assert_eq!(call.phase(), CallPhase::Closed);
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[cfg(feature = "l2tp-eap-tls")]
mod ppp;

#[test]
fn cancelling_a_request_never_admits_ppp_and_requires_the_final_ack() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let (mut call, first) = review.start_call(IDS, 1, 1500).unwrap();
    assert!(peer.open(&first).unwrap().is_some());
    assert!(call.stop_before_ppp().is_err());
    for (reply, expected) in [(SCCRP, 3), (ack(1, 2).as_slice(), 10)] {
        let packet = call.receive(&peer.seal(reply).unwrap()).unwrap().unwrap();
        let frame = peer.open(&packet).unwrap().unwrap();
        assert_eq!(&frame[18..20], &[0, expected]);
    }
    call.stop_before_ppp().unwrap();
    assert_eq!(call.phase(), CallPhase::WaitCall);
    let stop = call.receive(&peer.seal(ICRP).unwrap()).unwrap().unwrap();
    let frame = peer.open(&stop).unwrap().unwrap();
    assert_eq!(&frame[18..20], &[0, 4]);
    assert_eq!(call.phase(), CallPhase::Stopping);
    assert!(call.stop_before_ppp().is_err());
    for stale in [ack(2, 3), ack(2, 4)] {
        assert!(call.receive(&peer.seal(&stale).unwrap()).unwrap().is_none());
        if stale[11] == 3 {
            assert_eq!(call.phase(), CallPhase::Stopping);
        }
    }
    assert_eq!(call.phase(), CallPhase::Closed);
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

// Only the outer UDP exchanges below use loopback. The two derived SAs
// keep their original synthetic RFC 5737 selectors, never loopback selectors.
#[cfg(feature = "l2tp-transport")]
#[tokio::test]
async fn connected_socket_carries_protected_control_then_marked_ike_delete() {
    use crate::exchange::NON_ESP_MARKER;
    use crate::handshake::transport::socket;
    let (mut review, mut gateway, mut peer) = confirmed();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ex = Exchanger::connect(
        udp.local_addr().unwrap(),
        vpn_core::ConnectDeadline::new(Duration::from_secs(5), Duration::ZERO),
    )
    .await
    .unwrap();
    udp.connect(ex.local_addr().unwrap()).await.unwrap();
    let client = async {
        socket::control_only(&ex, &mut review).await.unwrap();
        socket::close(&ex, review).await.unwrap();
    };
    let lns = async {
        let mut buf = [0; 2048];
        let mut tunnel = [0; 2];
        for (seq, (kind, response)) in [
            (1, SCCRP),
            (3, ack(1, 2).as_slice()),
            (10, ICRP),
            (4, ack(2, 4).as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let n = udp.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[4..8], &((seq as u32) + 1).to_be_bytes());
            let frame = peer.open(&buf[..n]).unwrap().unwrap();
            assert_eq!(&frame[18..20], &[0, kind]);
            let mut answer = response.to_vec();
            if kind == 1 {
                tunnel.copy_from_slice(&frame[60..62]);
            }
            if kind == 10 {
                answer[6..8].copy_from_slice(&frame[26..28]);
            }
            answer[4..6].copy_from_slice(&tunnel);
            let reply = peer.seal(&answer).unwrap();
            udp.send(&reply).await.unwrap();
        }
        let n = udp.recv(&mut buf).await.unwrap();
        let request = buf[..n].strip_prefix(&NON_ESP_MARKER).unwrap();
        let reply = gateway.handle(request).pop().unwrap();
        assert_eq!(gateway.deletes, 1);
        udp.send(&[NON_ESP_MARKER.as_slice(), &reply].concat())
            .await
            .unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client, lns);
    })
    .await
    .unwrap();
}

#[cfg(all(target_os = "linux", feature = "l2tp-ipv4"))]
#[tokio::test]
async fn protected_udp_socket_mutual_tls_ipcp_udp_tcp_echo_and_stop() {
    let (mut review, mut gateway, peer) = confirmed();
    crate::handshake::transport::socket::lab::local_echo(&mut review, peer).await;
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}
