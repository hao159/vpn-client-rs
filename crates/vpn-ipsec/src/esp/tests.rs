use std::time::{Duration, Instant};

use super::*;
use crate::cbc_hmac::Integ;
use crate::testing::{
    ESP_CLIENT_SPI as CLIENT_SPI, ESP_GATEWAY_SPI as GATEWAY_SPI, esp_cbc_child as cbc_child,
    esp_pair as pair, ipv4, ipv6,
};

#[test]
fn round_trip_with_rfc4303_padding() {
    let (mut client, mut gateway) = pair();
    let now = Instant::now();
    let mut out = Vec::new();
    for (i, len) in (20..=27).enumerate() {
        let inner = ipv4(len);
        client.seal(&inner, &mut out).unwrap();
        let seq = u32::try_from(i + 1).unwrap();
        assert_eq!(out[..4], GATEWAY_SPI);
        assert_eq!(out[4..8], seq.to_be_bytes(), "sequence numbers start at 1");
        assert_eq!(
            out[8..16],
            u64::from(seq).to_be_bytes(),
            "the IV is the sequence number"
        );
        assert_eq!(
            (out.len() - HEADER_LEN - IV_LEN - ICV_LEN) % 4,
            0,
            "4-byte aligned"
        );
        assert!(out.len() <= len + ESP_OVERHEAD);
        assert_eq!(gateway.open(&out, now), Ok(EspInbound::Packet(inner)));
    }
}

#[test]
fn replays_and_foreign_spis_are_dropped() {
    let (mut client, mut gateway) = pair();
    let now = Instant::now();
    let mut out = Vec::new();
    client.seal(&ipv4(20), &mut out).unwrap();
    assert!(gateway.open(&out, now).is_ok());
    assert_eq!(gateway.open(&out, now), Err(EspDrop::Replay));
    let mut foreign = out.clone();
    foreign[0] ^= 1;
    assert_eq!(gateway.open(&foreign, now), Err(EspDrop::Spi));
    assert_eq!(gateway.open(&out[..30], now), Err(EspDrop::Short));
    // A late packet inside the window is still accepted, long after (no age limit).
    let mut first = Vec::new();
    client.seal(&ipv4(20), &mut first).unwrap();
    let mut second = Vec::new();
    client.seal(&ipv4(20), &mut second).unwrap();
    assert!(gateway.open(&second, now).is_ok());
    assert!(
        gateway
            .open(&first, now + Duration::from_secs(3600))
            .is_ok()
    );
}

#[test]
fn forged_high_sequence_does_not_move_the_window() {
    let (mut client, mut gateway) = pair();
    let now = Instant::now();
    let mut genuine = Vec::new();
    client.seal(&ipv4(20), &mut genuine).unwrap();
    let mut forged = genuine.clone();
    forged[4..8].copy_from_slice(&1_000u32.to_be_bytes());
    assert_eq!(gateway.open(&forged, now), Err(EspDrop::Authentication));
    let mut tampered = genuine.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(gateway.open(&tampered, now), Err(EspDrop::Authentication));
    // Had sequence 1000 been recorded, sequence 1 would now be outside the window.
    assert!(gateway.open(&genuine, now).is_ok());
}

#[test]
fn padding_and_next_header_are_checked() {
    let (mut client, mut gateway) = pair();
    let now = Instant::now();
    let inner = ipv4(20);
    let good = [&inner[..], &[1, 2, 2, 4]].concat();
    assert_eq!(
        gateway.open(&seal_raw(&mut client, 1, &good), now),
        Ok(EspInbound::Packet(inner.clone()))
    );
    let bad_pad = [&inner[..], &[1, 3, 2, 4]].concat();
    assert_eq!(
        gateway.open(&seal_raw(&mut client, 2, &bad_pad), now),
        Err(EspDrop::Padding)
    );
    let long_pad = [&[7, 4][..]].concat();
    assert_eq!(
        gateway.open(&seal_raw(&mut client, 3, &long_pad), now),
        Err(EspDrop::Padding)
    );
    let dummy = [&inner[..], &[1, 2, 2, 59]].concat();
    assert_eq!(
        gateway.open(&seal_raw(&mut client, 4, &dummy), now),
        Ok(EspInbound::Dummy)
    );
    let ipv6 = [&inner[..], &[1, 2, 2, 41]].concat();
    assert_eq!(
        gateway.open(&seal_raw(&mut client, 5, &ipv6), now),
        Err(EspDrop::NextHeader(41))
    );
    // A rejected padding check did not record its sequence number.
    let again = [&inner[..], &[1, 2, 2, 4]].concat();
    assert!(gateway.open(&seal_raw(&mut client, 2, &again), now).is_ok());
}

#[test]
fn sequence_numbers_never_wrap() {
    let (mut client, _) = pair();
    client.next_seq = u64::from(u32::MAX);
    let mut out = Vec::new();
    client.seal(&ipv4(20), &mut out).unwrap();
    assert_eq!(out[4..8], u32::MAX.to_be_bytes());
    assert_eq!(
        client.seal(&ipv4(20), &mut out),
        Err(SealError::SequenceExhausted)
    );
    assert_eq!(
        client.seal(&ipv4(20), &mut out),
        Err(SealError::SequenceExhausted)
    );
}

#[test]
fn cbc_round_trips_with_block_padding_and_rejects_tampering() {
    for integ in Integ::ALL {
        let mut client = EspSa::new(&cbc_child(CLIENT_SPI, GATEWAY_SPI, 1, 2, integ)).unwrap();
        let mut gateway = EspSa::new(&cbc_child(GATEWAY_SPI, CLIENT_SPI, 2, 1, integ)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        for len in 20..=36 {
            client.seal(&ipv4(len), &mut out).unwrap();
            let body = out.len() - HEADER_LEN - BLOCK_LEN - integ.tag_len();
            assert_eq!(body % BLOCK_LEN, 0, "{len}");
            assert!(out.len() <= len + ESP_OVERHEAD);
            // Every byte, SPI and sequence number included, is authenticated.
            for i in 0..out.len() {
                let mut forged = out.clone();
                forged[i] ^= 0x01;
                assert!(gateway.open(&forged, now).is_err(), "byte {i} flipped");
            }
            assert_eq!(
                gateway.open(&out, now),
                Ok(EspInbound::Packet(ipv4(len))),
                "{integ:?} {len}"
            );
            // Replays are dropped after the window recorded the packet.
            assert_eq!(gateway.open(&out, now), Err(EspDrop::Replay));
        }
        // A packet sealed with the AES-GCM SA of the same SPIs does not authenticate.
        let mut fresh = EspSa::new(&cbc_child(GATEWAY_SPI, CLIENT_SPI, 2, 1, integ)).unwrap();
        let (mut gcm_client, _) = pair();
        gcm_client.seal(&ipv4(40), &mut out).unwrap();
        assert_eq!(fresh.open(&out, now), Err(EspDrop::Authentication));
    }
}

/// A child SA the gateway created by a rekey: the gateway, as exchange initiator, seals
/// with `encr_i`, and we, as responder, seal with `encr_r`. Same keys, mirrored roles.
#[test]
fn a_responder_child_seals_with_the_responder_keys() {
    for integ in [None, Some(Integ::Sha256)] {
        let child = |role, inbound, outbound| {
            let mut c = match integ {
                None => crate::testing::esp_child(inbound, outbound, 1, 2),
                Some(i) => cbc_child(inbound, outbound, 1, 2, i),
            };
            c.role = role;
            c
        };
        let mut ours = EspSa::new(&child(
            crate::keys::Role::Responder,
            CLIENT_SPI,
            GATEWAY_SPI,
        ))
        .unwrap();
        let mut gateway = EspSa::new(&child(
            crate::keys::Role::Initiator,
            GATEWAY_SPI,
            CLIENT_SPI,
        ))
        .unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        ours.seal(&ipv4(40), &mut out).unwrap();
        assert_eq!(gateway.open(&out, now), Ok(EspInbound::Packet(ipv4(40))));
        gateway.seal(&ipv4(41), &mut out).unwrap();
        assert_eq!(ours.open(&out, now), Ok(EspInbound::Packet(ipv4(41))));
        // Sealing with the initiator keys, as the old code did, fails at the gateway.
        let mut wrong = EspSa::new(&child(
            crate::keys::Role::Initiator,
            CLIENT_SPI,
            GATEWAY_SPI,
        ))
        .unwrap();
        for _ in 0..2 {
            // The second packet carries a sequence number the gateway has not seen.
            wrong.seal(&ipv4(40), &mut out).unwrap();
        }
        assert_eq!(gateway.open(&out, now), Err(EspDrop::Authentication));
    }
}

#[test]
fn an_ipv6_packet_is_sealed_with_next_header_41() {
    let now = Instant::now();
    let suites = std::iter::once(None).chain(Integ::ALL.map(Some));
    for integ in suites {
        let (mut client, mut gateway) = match integ {
            None => pair(),
            Some(integ) => (
                EspSa::new(&cbc_child(CLIENT_SPI, GATEWAY_SPI, 1, 2, integ)).unwrap(),
                EspSa::new(&cbc_child(GATEWAY_SPI, CLIENT_SPI, 2, 1, integ)).unwrap(),
            ),
        };
        let mut out = Vec::new();
        for (inner, next_header) in [(ipv4(40), 4), (ipv6(40), 41), (ipv6(57), 41)] {
            client.seal(&inner, &mut out).unwrap();
            assert!(out.len() <= inner.len() + ESP_OVERHEAD);
            assert_eq!(gateway.open_any(&out, now), Ok((next_header, inner)));
        }
    }
}

#[test]
fn ipv6_needs_to_be_negotiated_and_the_next_header_to_match() {
    let (mut client, mut gateway) = pair();
    let now = Instant::now();
    let packet = |inner: &[u8], next_header| [inner, &[1, 2, 2, next_header]].concat();
    let cases = [
        (ipv4(20), 4, false, true),
        (ipv4(20), 4, true, true),
        (ipv6(40), 41, true, true),
        (ipv6(40), 41, false, false),
        (ipv6(40), 4, true, false),
        (ipv4(20), 41, true, false),
        (Vec::new(), 4, true, false),
        (Vec::new(), 41, true, false),
    ];
    for (seq, (inner, next_header, negotiated, ok)) in (1..).zip(cases) {
        let sealed = seal_raw(&mut client, seq, &packet(&inner, next_header));
        let expected = if ok {
            Ok(EspInbound::Packet(inner))
        } else {
            Err(EspDrop::NextHeader(next_header))
        };
        assert_eq!(
            gateway.open_tunnel(negotiated, &sealed, now),
            expected,
            "packet {seq}"
        );
    }
}
