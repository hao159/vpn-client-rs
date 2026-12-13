//! Synthetic in-memory calls only. No peer, keys, OS networking or external profile.
use super::*;

fn nz(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).unwrap()
}

const LOCAL: Ids = Ids {
    tunnel: NonZeroU16::new(0x1234).unwrap(),
    session: NonZeroU16::new(0x56).unwrap(),
};

fn reply(tunnel: u16) -> Vec<u8> {
    wire::encode(0x1234, 0, 0, 1, Message::StartReply(nz(tunnel)))
}

fn open(tunnel: u16, session: u16) -> Call {
    let (mut call, start) = Call::start(LOCAL, 0x01020304, 10_000_000);
    assert_eq!(call.phase(), Phase::WaitTunnel);
    assert_eq!(call.encode_ppp(&[1]), Err(Error::State));
    assert_eq!(call.retransmit(), Some(start.clone()));
    assert_eq!(
        &start[..20],
        &[
            0xc8, 2, 0, 70, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 8, 0, 0, 0, 0, 0, 1
        ]
    );
    assert_eq!(&start[20..28], &[0x80, 8, 0, 0, 0, 2, 1, 0]);
    assert_eq!(&start[54..62], &[0x80, 8, 0, 0, 0, 9, 0x12, 0x34]);

    let confirm = call.receive_control(&reply(tunnel)).unwrap().unwrap();
    assert_eq!(
        confirm,
        wire::encode(tunnel, 0, 1, 1, Message::ConfirmTunnel)
    );
    assert_eq!(call.phase(), Phase::WaitAck);
    let ack = [0xc8, 2, 0, 12, 0x12, 0x34, 0, 0, 0, 1, 0, 2];
    let request = call.receive_control(&ack).unwrap().unwrap();
    assert_eq!(call.phase(), Phase::WaitCall);
    assert_eq!(
        &request[8..],
        &[
            0, 2, 0, 1, 0x80, 8, 0, 0, 0, 0, 0, 10, 0x80, 8, 0, 0, 0, 14, 0, 0x56, 0x80, 10, 0, 0,
            0, 15, 1, 2, 3, 4
        ]
    );
    assert_eq!(call.receive_control(&ack), Ok(None));
    assert_eq!(call.retransmit(), Some(request));

    let answer = wire::encode(0x1234, 0x56, 1, 3, Message::ReplyCall(nz(session)));
    let connected = call.receive_control(&answer).unwrap().unwrap();
    assert_eq!(call.phase(), Phase::Ppp);
    assert_eq!(
        connected,
        wire::encode(tunnel, session, 3, 2, Message::ConfirmCall(10_000_000))
    );
    assert_eq!(
        &connected[20..],
        &[
            0x80, 10, 0, 0, 0, 24, 0, 0x98, 0x96, 0x80, 0x80, 10, 0, 0, 0, 19, 0, 0, 0, 1
        ]
    );
    call
}

#[test]
fn exchange_uses_recipient_ids_and_does_not_touch_ppp_bytes() {
    let mut call = open(0x789a, 0x4321);
    let ppp = [0xc0, 0x21, 1, 9, 0, 4];
    let data = call.encode_ppp(&ppp).unwrap();
    assert_eq!(data, [0, 2, 0x78, 0x9a, 0x43, 0x21, 0xc0, 0x21, 1, 9, 0, 4]);
    assert_eq!(call.decode_ppp(&data), Err(Error::WrongRecipient));
    assert_eq!(
        call.decode_ppp(&[0, 2, 0x12, 0x34, 0, 0x56, 0xc0, 0x21, 1, 9, 0, 4])
            .unwrap(),
        ppp
    );

    // L, S, O and P flags, with three bytes of padding and independent data sequence.
    let packed = [
        0x4b, 2, 0, 23, 0x12, 0x34, 0, 0x56, 0, 78, 0, 0, 0, 3, 0x10, 0x20, 0x30, 0xc0, 0x21, 1, 9,
        0, 4,
    ];
    assert_eq!(call.decode_ppp(&packed).unwrap(), ppp);
    let ack = wire::encode(0x1234, 0, 2, 4, Message::Ack);
    assert_eq!(call.receive_control(&ack), Ok(None));
    assert_eq!(call.retransmit(), None);
}

#[test]
fn control_ack_and_retransmission_have_independent_counters() {
    let mut call = open(5, 6);
    let outstanding = call.retransmit().unwrap();
    let hello = wire::encode(0x1234, 0, 2, 3, Message::Hello);
    let ack = wire::encode(5, 0, 4, 3, Message::Ack);
    assert_eq!(call.receive_control(&hello), Ok(Some(ack.clone())));
    assert_eq!(call.receive_control(&hello), Ok(Some(ack.clone())));
    let future = wire::encode(0x1234, 0, 4, 4, Message::Hello);
    assert_eq!(call.receive_control(&future), Ok(Some(ack)));
    let retry = call.retransmit().unwrap();
    assert_eq!(&retry[..10], &outstanding[..10]);
    assert_eq!(&retry[10..12], &[0, 3]);
    assert_eq!(&retry[12..], &outstanding[12..]);
    let next = wire::encode(0x1234, 0, 3, 4, Message::Hello);
    assert_eq!(
        call.receive_control(&next),
        Ok(Some(wire::encode(5, 0, 4, 4, Message::Ack)))
    );
    assert_eq!(call.retransmit(), None);
}

#[test]
fn call_close_is_local_and_peer_can_repeat_a_stop() {
    let mut one = open(5, 6);
    let mut two = open(7, 8);
    let stop = wire::encode(0x1234, 0, 2, 4, Message::Stop(nz(5)));
    let ack = wire::encode(5, 0, 4, 3, Message::Ack);
    assert_eq!(one.receive_control(&stop), Ok(Some(ack.clone())));
    assert_eq!(one.receive_control(&stop), Ok(Some(ack)));
    assert_eq!(one.phase(), Phase::Draining);
    assert_eq!(one.retransmit(), None);
    assert_eq!(one.encode_ppp(&[1]), Err(Error::State));
    assert_eq!(two.encode_ppp(&[1]).unwrap(), [0, 2, 0, 7, 0, 8, 1]);
    let cdn = wire::encode(0x1234, 0x56, 2, 4, Message::Disconnect(nz(8)));
    assert_eq!(
        two.receive_control(&cdn),
        Ok(Some(wire::encode(7, 0, 4, 3, Message::Ack)))
    );
    assert_eq!(two.phase(), Phase::Draining);
}

#[test]
fn truncated_controls_and_foreign_ids_do_not_advance_the_call() {
    let (mut call, start) = Call::start(LOCAL, 20, 1000);
    let reply = reply(7);
    for end in 0..reply.len() {
        assert_eq!(call.receive_control(&reply[..end]), Err(Error::Format));
    }
    let other = wire::encode(9, 0, 0, 1, Message::StartReply(nz(7)));
    assert_eq!(call.receive_control(&other), Err(Error::WrongRecipient));
    assert_eq!(call.phase(), Phase::WaitTunnel);
    assert_eq!(call.retransmit(), Some(start));
    call.receive_control(&reply).unwrap();
    call.close();
    assert_eq!(call.retransmit(), None);
}

#[test]
fn vendor_optional_is_skipped_but_mandatory_clears_context() {
    for mandatory in [false, true] {
        let mut packet = reply(17);
        packet.extend_from_slice(&[if mandatory { 0x80 } else { 0 }, 6, 0, 44, 0, 1]);
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        let (mut call, _) = Call::start(LOCAL, 7, 1000);
        let result = call.receive_control(&packet);
        if mandatory {
            assert_eq!(result, Err(Error::Unsupported));
            assert_eq!(call.phase(), Phase::Closed);
            assert_eq!(call.retransmit(), None);
        } else {
            assert_eq!(
                result,
                Ok(Some(wire::encode(17, 0, 1, 1, Message::ConfirmTunnel)))
            );
        }
    }
}

#[test]
fn sequence_wrap_and_data_bounds() {
    let mut call = open(1, 2);
    call.nr = u16::MAX;
    let hello = wire::encode(0x1234, 0, u16::MAX, 4, Message::Hello);
    let ack = wire::encode(1, 0, 4, 0, Message::Ack);
    assert_eq!(call.receive_control(&hello), Ok(Some(ack.clone())));
    assert_eq!(call.receive_control(&hello), Ok(Some(ack)));
    assert_eq!(call.encode_ppp(&[]), Err(Error::Format));
    assert_eq!(call.encode_ppp(&vec![1; 65_530]), Err(Error::Format));
    assert_eq!(
        call.decode_ppp(&[2, 2, 0x12, 0x34, 0, 0x56, 0, 9, 1]),
        Err(Error::Format)
    );
}

#[test]
fn local_stop_drains_the_last_flight_and_cancel_means_silence() {
    let mut call = open(91, 92);
    assert_eq!(call.request_stop(), Err(Error::State));
    call.receive_control(&wire::encode(0x1234, 0, 2, 4, Message::Ack))
        .unwrap();
    let stop = call.request_stop().unwrap();
    assert_eq!(call.phase(), Phase::Stopping);
    assert_eq!(call.encode_ppp(&[2]), Err(Error::State));
    assert_eq!(call.retransmit(), Some(stop.clone()));
    assert_eq!(stop, wire::encode(91, 0, 4, 2, Message::Stop(nz(0x1234))));
    let ack = wire::encode(0x1234, 0, 2, 5, Message::Ack);
    assert_eq!(call.receive_control(&ack), Ok(None));
    assert_eq!(call.phase(), Phase::Closed);
    assert_eq!(call.retransmit(), None);
    let mut other = open(90, 33);
    other.close();
    assert_eq!(other.receive_control(&reply(90)), Err(Error::State));
}

#[test]
fn independent_reply_bytes_and_piggyback_ack_progress_the_call() {
    let (mut call, _) = Call::start(LOCAL, 7, 1500);
    // Tunnel ID 5, host "lns", sync + async support, default receive window.
    let response = [
        0xc8, 2, 0, 55, 0x12, 0x34, 0, 0, 0, 0, 0, 1, 0x80, 8, 0, 0, 0, 0, 0, 2, 0x80, 8, 0, 0, 0,
        2, 1, 0, 0x80, 10, 0, 0, 0, 3, 0, 0, 0, 3, 0x80, 9, 0, 0, 0, 7, b'l', b'n', b's', 0x80, 8,
        0, 0, 0, 9, 0, 5,
    ];
    assert_eq!(
        call.receive_control(&response),
        Ok(Some(wire::encode(5, 0, 1, 1, Message::ConfirmTunnel)))
    );
    let hello = wire::encode(0x1234, 0, 1, 2, Message::Hello);
    assert_eq!(
        call.receive_control(&hello),
        Ok(Some(wire::encode(
            5,
            0,
            2,
            2,
            Message::RequestCall(nz(0x56), 7)
        )))
    );
    assert_eq!(call.phase(), Phase::WaitCall);
}
