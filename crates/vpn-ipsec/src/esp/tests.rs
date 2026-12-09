use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::*;
use crate::cbc_hmac::Integ;
use crate::keys::ChildKeys;

const CLIENT_SPI: [u8; 4] = [0xc0, 0, 0, 1];
const GATEWAY_SPI: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];

fn child(inbound: [u8; 4], outbound: [u8; 4], seal: u8, open: u8) -> ChildSa {
    ChildSa {
        inbound_spi: inbound,
        outbound_spi: outbound,
        cipher: Cipher::Gcm { key_len: 32 },
        keys: ChildKeys {
            encr_i: Zeroizing::new(vec![seal; 36]),
            integ_i: Zeroizing::new(Vec::new()),
            encr_r: Zeroizing::new(vec![open; 36]),
            integ_r: Zeroizing::new(Vec::new()),
        },
    }
}

/// The client's SA and the gateway's mirror image of it.
fn pair() -> (EspSa, EspSa) {
    (
        EspSa::new(&child(CLIENT_SPI, GATEWAY_SPI, 1, 2)).unwrap(),
        EspSa::new(&child(GATEWAY_SPI, CLIENT_SPI, 2, 1)).unwrap(),
    )
}

fn ipv4(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p
}

/// Seals an arbitrary plaintext (inner packet, padding and trailer already appended).
fn seal_raw(sa: &mut EspSa, seq: u32, plaintext: &[u8]) -> Vec<u8> {
    let iv = u64::from(seq).to_be_bytes();
    let mut out = [&sa.outbound_spi[..], &seq.to_be_bytes(), &iv].concat();
    let mut body = plaintext.to_vec();
    let Protection::Gcm(keys) = &sa.protection else {
        panic!("AES-GCM keys")
    };
    let (seal_key, seal_salt) = (&keys.seal_key, &keys.seal_salt);
    let tag = seal_key
        .seal_in_place_separate_tag(
            nonce(seal_salt, &iv),
            Aad::from(&out[..HEADER_LEN]),
            &mut body,
        )
        .unwrap();
    out.extend_from_slice(&body);
    out.extend_from_slice(tag.as_ref());
    out
}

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

fn cbc_child(inbound: [u8; 4], outbound: [u8; 4], seal: u8, open: u8, integ: Integ) -> ChildSa {
    ChildSa {
        inbound_spi: inbound,
        outbound_spi: outbound,
        cipher: Cipher::Cbc { key_len: 16, integ },
        keys: ChildKeys {
            encr_i: Zeroizing::new(vec![seal; 16]),
            integ_i: Zeroizing::new(vec![seal ^ 0x80; integ.key_len()]),
            encr_r: Zeroizing::new(vec![open; 16]),
            integ_r: Zeroizing::new(vec![open ^ 0x80; integ.key_len()]),
        },
    }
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
