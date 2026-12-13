//! Exercise only the public sans-I/O surface. Section 4.7 data below is a
//! published Microsoft protocol example, not a profile or a private capture.
use vpn_sstp::{CONNECT_REQUEST, Call, Error, Event, MAX_PACKET, packet_len};
use zeroize::Zeroizing;

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn ack() -> [u8; 48] {
    bytes(concat!(
        "10010030000200010004002800000002",
        "412b489aebd7ecc7d08966f26be7cd72b231a0e9210d7c91b308862b0344c435"
    ))
}

#[test]
fn microsoft_sha256_binding_is_byte_exact() {
    // MS-SSTP §4.7: the public SHA-256 test vector.
    let certificate = bytes("7993ef314c493dace9f02d60e7e61c84b6690aafe9d7aeea92cbbe8ad599422d");
    let hlak = Zeroizing::new(bytes(
        "2a1bb40d55ab0f5ef32f06f2b3cc73c48fd3fac41d7a1315a19228d9024ca164",
    ));
    let mut call = Call::new(certificate);
    assert_eq!(CONNECT_REQUEST, bytes("1001000e00010001000100060001"));
    assert!(matches!(call.receive(&ack()), Ok(Event::Authenticate)));
    let expected = bytes(concat!(
        "10010070000400010003006800000002",
        "412b489aebd7ecc7d08966f26be7cd72b231a0e9210d7c91b308862b0344c435",
        "7993ef314c493dace9f02d60e7e61c84b6690aafe9d7aeea92cbbe8ad599422d",
        "52a68efd8cffbf52770b8f0fe8ec73716583af6d611eb6d179b3b20840985449"
    ));
    assert_eq!(call.bind(&hlak).unwrap(), expected);
    assert_eq!(call.bind(&hlak), Err(Error::State));
}

#[test]
fn control_before_binding_then_data_echo_and_graceful_close() {
    let mut call = Call::new([4; 32]);
    let mut both = ack();
    both[15] = 3; // SHA-1 and SHA-256 offered. Select only SHA-256.
    let key = Zeroizing::new([1; 32]);
    assert_eq!(call.bind(&key), Err(Error::State));
    assert!(matches!(call.receive(&both), Ok(Event::Authenticate)));
    let lcp = [0xff, 3, 0xc0, 0x21, 1, 1, 0, 4];
    let msg = call.send_ppp(&lcp).unwrap();
    assert_eq!(msg[..4], [0x10, 0, 0, 12]);
    assert!(matches!(call.receive(&msg), Ok(Event::Ppp(p)) if p == lcp));
    assert!(matches!(
        call.send_ppp(&[0, 0x21, 0x45]),
        Err(Error::Protocol)
    ));
    assert_eq!(call.bind(&key).unwrap()[15], 2);

    let mut payload = vec![0; MAX_PACKET - 4];
    payload[1] = 0x21;
    let wire = call.send_ppp(&payload).unwrap();
    assert_eq!(wire.len(), MAX_PACKET);
    assert!(matches!(call.receive(&wire), Ok(Event::Ppp(ppp)) if ppp == payload));
    payload.push(0);
    assert!(matches!(call.send_ppp(&payload), Err(Error::Packet)));
    assert_eq!(call.echo().unwrap(), bytes("1001000800080000"));
    assert!(matches!(
        call.receive(&bytes::<8>("1001000800090000")),
        Ok(Event::Echoed)
    ));
    assert!(
        matches!(call.receive(&bytes::<8>("1001000800080000")), Ok(Event::Reply(r)) if r == bytes("1001000800090000"))
    );
    assert_eq!(
        call.disconnect().unwrap(),
        bytes("10010014000600010002000c0000000000000000")
    );
    assert!(matches!(
        call.receive(&bytes::<8>("1001000800070000")),
        Ok(Event::Disconnected)
    ));
    assert!(matches!(call.send_ppp(&lcp), Err(Error::State)));
}

#[test]
fn both_forms_of_remote_close_are_terminal() {
    for frame in [
        bytes::<8>("1001000800060000").to_vec(),
        bytes::<20>("10010014000600010002000c0000000000000000").to_vec(),
    ] {
        let mut call = Call::new([1; 32]);
        call.receive(&ack()).unwrap();
        assert!(
            matches!(call.receive(&frame), Ok(Event::Reply(r)) if r == bytes("1001000800070000"))
        );
        assert_eq!(call.bind(&Zeroizing::new([1; 32])), Err(Error::State));
    }
}

#[test]
fn no_sha1_only_or_keyless_fallback() {
    let mut call = Call::new([1; 32]);
    let mut sha1 = ack();
    sha1[15] = 1;
    assert!(matches!(call.receive(&sha1), Err(Error::NoSha256)));
    assert!(matches!(call.receive(&ack()), Err(Error::State)));
    let mut call = Call::new([1; 32]);
    call.receive(&ack()).unwrap();
    assert_eq!(call.bind(&Zeroizing::new([0; 32])), Err(Error::NoKey));
    assert_eq!(call.bind(&Zeroizing::new([1; 32])), Err(Error::State));
}

#[test]
fn reserved_bits_are_ignored_but_length_count_and_phase_must_match() {
    let mut frame = ack();
    frame[1] = 0xff;
    frame[2] = 0xf0;
    frame[8] = 0xaa;
    frame[10] = 0x70;
    frame[12] = 9;
    assert_eq!(packet_len(frame[..4].try_into().unwrap()), Ok(48));
    let mut call = Call::new([1; 32]);
    assert!(matches!(call.receive(&frame), Ok(Event::Authenticate)));
    assert!(matches!(call.receive(&frame), Err(Error::State)));
    for i in 0..frame.len() {
        assert!(matches!(
            Call::new([1; 32]).receive(&frame[..i]),
            Err(Error::Packet)
        ));
    }
    for index in [0, 3, 7, 9, 11] {
        let mut changed = frame;
        changed[index] ^= 1;
        assert!(matches!(
            Call::new([1; 32]).receive(&changed),
            Err(Error::Packet)
        ));
    }
}

#[test]
fn out_of_order_and_aborted_calls_cannot_resume() {
    for frame in [
        bytes::<8>("1001000800050000"),
        bytes::<8>("1001000800030000"),
    ] {
        let mut call = Call::new([1; 32]);
        assert!(matches!(call.receive(&frame), Err(Error::Declined)));
        assert!(matches!(call.receive(&ack()), Err(Error::State)));
    }
    let mut call = Call::new([1; 32]);
    call.receive(&ack()).unwrap();
    let premature_ip = [0x10, 0, 0, 7, 0, 0x21, 0x45];
    assert!(matches!(call.receive(&premature_ip), Err(Error::Protocol)));
    assert_eq!(call.bind(&Zeroizing::new([1; 32])), Err(Error::State));
}
