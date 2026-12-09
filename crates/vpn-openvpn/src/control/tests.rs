use std::time::{Duration, Instant};

use rustls::ProtocolVersion;
use rustls::version::{TLS12, TLS13};
use vpn_core::VpnError;

use super::*;
use crate::testing::{Pki, TestServer, run_handshake};
use crate::wire::{ACK_V1, ControlPacket};

fn client(pki: &Pki) -> ControlChannel {
    ControlChannel::new(pki.client_config(), "127.0.0.1".parse().unwrap()).unwrap()
}

fn handshake(versions: &[&'static rustls::SupportedProtocolVersion], drop_every: u32) {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(versions, None));
    run_handshake(&mut c, &mut s, drop_every, 500).unwrap();
    let est = c.take_established().unwrap();
    assert_eq!(est.push.address, "10.208.0.2/24".parse().unwrap());
    assert_eq!(est.push.peer_id, 3);
    assert_eq!(
        *est.keys,
        *s.keys.unwrap(),
        "both sides export the same EKM"
    );
    assert_eq!(
        est.tls_version,
        Some(if versions == [&TLS12] {
            ProtocolVersion::TLSv1_2
        } else {
            ProtocolVersion::TLSv1_3
        })
    );
    assert!(c.take_established().is_none());
}

#[test]
fn handshake_tls13() {
    handshake(&[&TLS13, &TLS12], 0);
}

#[test]
fn handshake_forced_tls12() {
    handshake(&[&TLS12], 0);
}

#[test]
fn handshake_over_lossy_pipe() {
    handshake(&[&TLS13], 3);
    handshake(&[&TLS12], 4);
}

fn expect_rejected(err: VpnError, needle: &str) {
    match err {
        VpnError::Rejected(m) => assert!(m.contains(needle), "{m}"),
        other => panic!("expected Rejected containing {needle}, got {other:?}"),
    }
}

/// A handshake failure before the server authenticated is retryable, so a forged
/// handshake record cannot end the session; the reason is kept for the final error.
fn expect_retryable_before_auth(err: VpnError, needle: &str) {
    match err {
        VpnError::Handshake(m) => {
            assert!(m.contains(needle), "{m}");
            assert!(m.contains("before the server was authenticated"), "{m}");
        }
        other => panic!("expected a retryable Handshake containing {needle}, got {other:?}"),
    }
}

#[test]
fn handshake_signed_by_another_key_is_refused_and_retryable() {
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let pki = Pki::new();
        let thief = pki.ca.server();
        let mut c = client(&pki);
        let mut s = TestServer::new(pki.server_config(versions, Some(&thief)));
        let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
        expect_retryable_before_auth(err, "BadSignature");
        assert!(s.keys.is_none());
    }
}

#[test]
fn tls12_server_without_ems_is_refused_and_retryable() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(&[&TLS12], None));
    s.strip_ems = true;
    let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
    expect_retryable_before_auth(err, "ExtendedMasterSecret");
}

#[test]
fn server_from_other_ca_is_refused_and_retryable() {
    let pki = Pki::new();
    let other = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(other.server_config(&[&TLS13], None));
    let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
    // Both test CAs share a subject name, so webpki finds the wrong issuer and fails
    // on its signature; a differently named CA fails with UnknownIssuer.
    expect_retryable_before_auth(err, "invalid peer certificate");
}

#[test]
fn compression_push_is_refused() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
    s.push_reply = format!("{},compress stub-v2", crate::testing::PUSH_REPLY);
    let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
    expect_rejected(err, "compress");
}

#[test]
fn auth_failed_is_terminal_and_sanitized() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
    s.push_reply = format!("AUTH_FAILED,bad\x01\x7fcert{}", "x".repeat(300));
    let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
    let VpnError::Rejected(m) = err else {
        panic!("{err:?}")
    };
    assert!(m.starts_with("server: AUTH_FAILED,badcert"), "{m}");
    assert!(m.len() <= "server: AUTH_FAILED".len() + 128);
}

#[test]
fn halt_and_restart_during_connect_are_terminal() {
    for msg in ["HALT", "RESTART,server shutting down"] {
        let pki = Pki::new();
        let mut c = client(&pki);
        let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
        s.push_reply = msg.to_owned();
        let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
        assert!(matches!(err, VpnError::Rejected(_)), "{msg}: {err:?}");
    }
}

/// Established client and server, plus the time the handshake ended.
fn established() -> (ControlChannel, TestServer, Instant) {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
    let now = run_handshake(&mut c, &mut s, 0, 100).unwrap();
    c.take_established().unwrap();
    (c, s, now)
}

fn deliver(c: &mut ControlChannel, s: &mut TestServer, now: Instant) -> Result<bool, VpnError> {
    let mut auth = false;
    while let Some(d) = s.poll_transmit(now) {
        auth |= c.handle_datagram(&d, now)?;
    }
    Ok(auth)
}

#[test]
fn repeated_push_reply_is_acked_and_ignored() {
    let (mut c, mut s, now) = established();
    s.send_text(crate::testing::PUSH_REPLY);
    assert!(
        deliver(&mut c, &mut s, now).unwrap(),
        "authenticated plaintext"
    );
    assert!(c.is_established());
    let ack = c.poll_transmit(now).unwrap().unwrap();
    assert_eq!(ControlPacket::decode(&ack).unwrap().opcode, ACK_V1);
}

#[test]
fn restart_after_establishment_is_tunnel_lost_and_halt_rejected() {
    let (mut c, mut s, now) = established();
    s.send_text("RESTART");
    assert!(matches!(
        deliver(&mut c, &mut s, now),
        Err(VpnError::TunnelLost(_))
    ));
    let (mut c, mut s, now) = established();
    s.send_text("HALT");
    assert!(matches!(
        deliver(&mut c, &mut s, now),
        Err(VpnError::Rejected(_))
    ));
}

fn raw(
    opcode: u8,
    sid: [u8; 8],
    acks: &[u32],
    ack_sid: Option<[u8; 8]>,
    id: Option<u32>,
) -> Vec<u8> {
    raw_with(opcode, sid, acks, ack_sid, id, &[])
}

fn raw_with(
    opcode: u8,
    sid: [u8; 8],
    acks: &[u32],
    ack_sid: Option<[u8; 8]>,
    id: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    ControlPacket {
        opcode,
        key_id: if opcode == SOFT_RESET_V1 { 1 } else { 0 },
        session_id: sid,
        acks: acks.to_vec(),
        ack_session_id: ack_sid,
        message_id: id,
        payload: payload.to_vec(),
    }
    .encode(&mut out);
    out
}

#[test]
fn soft_reset_on_pinned_session_names_the_renegotiation_limit() {
    let (mut c, s, now) = established();
    let err = c
        .handle_datagram(&raw(SOFT_RESET_V1, s.sid, &[], None, Some(9)), now)
        .unwrap_err();
    assert!(
        matches!(&err, VpnError::TunnelLost(m) if m.contains("reneg-sec")),
        "{err:?}"
    );
}

#[test]
fn foreign_sessions_are_dropped_silently() {
    let (mut c, s, now) = established();
    let other = [0x11; 8];
    // Another server session, including a second reset and a soft reset.
    assert!(
        !c.handle_datagram(&raw(HARD_RESET_SERVER_V2, other, &[], None, Some(0)), now)
            .unwrap()
    );
    assert!(
        !c.handle_datagram(&raw(SOFT_RESET_V1, other, &[], None, Some(0)), now)
            .unwrap()
    );
    assert!(
        !c.handle_datagram(&raw(CONTROL_V1, other, &[], None, Some(50)), now)
            .unwrap()
    );
    // Pinned session acknowledging a session that is not ours.
    assert!(
        !c.handle_datagram(&raw(ACK_V1, s.sid, &[1], Some(other), None), now)
            .unwrap()
    );
    // A reset with another message id on the pinned session.
    assert!(
        !c.handle_datagram(&raw(HARD_RESET_SERVER_V2, s.sid, &[], None, Some(5)), now)
            .unwrap()
    );
    // Out of the receive window.
    c.handle_datagram(&raw(CONTROL_V1, s.sid, &[], None, Some(1_000)), now)
        .unwrap();
    // Garbage.
    c.handle_datagram(&[0xff, 1, 2], now).unwrap();
    let d = c.drops();
    assert_eq!(d.foreign_session, 5);
    assert_eq!(d.out_of_window, 1);
    assert_eq!(d.malformed, 1);
    assert!(c.is_established());
}

#[test]
fn retransmitted_server_reset_is_reacknowledged() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let now = Instant::now();
    let hello = c.poll_transmit(now).unwrap().unwrap();
    let local = ControlPacket::decode(&hello).unwrap().session_id;
    let sid = [0x42; 8];
    let reset = raw(HARD_RESET_SERVER_V2, sid, &[0], Some(local), Some(0));
    c.handle_datagram(&reset, now).unwrap();
    while c.poll_transmit(now).unwrap().is_some() {}
    c.handle_datagram(&reset, now).unwrap();
    let ack = ControlPacket::decode(&c.poll_transmit(now).unwrap().unwrap()).unwrap();
    assert_eq!(ack.acks, vec![0]);
    assert_eq!(c.drops(), ControlDrops::default());
}

#[test]
fn first_packet_must_be_a_server_reset() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let now = Instant::now();
    c.poll_transmit(now).unwrap();
    assert!(
        !c.handle_datagram(&raw(CONTROL_V1, [1; 8], &[], None, Some(0)), now)
            .unwrap()
    );
    // A reset that does not acknowledge our reset (what a blind spoofer can send), or
    // acknowledges another session, does not pin the session.
    for p in [
        raw(HARD_RESET_SERVER_V2, [2; 8], &[], None, Some(0)),
        raw(HARD_RESET_SERVER_V2, [3; 8], &[0], Some([9; 8]), Some(0)),
    ] {
        assert!(!c.handle_datagram(&p, now).unwrap());
    }
    assert_eq!(c.drops().foreign_session, 3);
    assert!(c.remote_sid.is_none());
}

#[test]
fn oversized_control_message_fails_closed() {
    let (mut c, mut s, now) = established();
    s.send_text(&"A".repeat(MAX_CONTROL_MESSAGE + 1));
    assert!(
        matches!(deliver(&mut c, &mut s, now), Err(VpnError::Handshake(m)) if m.contains("exceeds"))
    );
}

#[test]
fn push_request_is_retried_until_a_reply_arrives() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
    s.push_reply = "INFO,not yet".into();
    let mut now = Instant::now();
    for _ in 0..40 {
        while let Some(d) = c.poll_transmit(now).unwrap() {
            s.handle(&d).unwrap();
        }
        while let Some(d) = s.poll_transmit(now) {
            c.handle_datagram(&d, now).unwrap();
        }
        now += Duration::from_millis(500);
    }
    assert!(s.pushes_sent >= 3, "{}", s.pushes_sent);
    assert!(!c.is_established());
}

#[test]
fn key_method_2_layout() {
    let m = key_method_2().unwrap();
    assert_eq!(&m[..5], &[0, 0, 0, 0, 2]);
    let mut r = Reader(&m[5 + 112..]);
    let opts_len = usize::from(r.u16().unwrap());
    let opts = r.take(opts_len).unwrap();
    assert!(opts.ends_with(b"tls-client\0"));
    assert_eq!(r.u16().unwrap(), 0);
    assert_eq!(r.u16().unwrap(), 0);
    let pi_len = usize::from(r.u16().unwrap());
    let pi = std::str::from_utf8(r.take(pi_len).unwrap()).unwrap();
    assert!(r.0.is_empty());
    assert!(pi.contains("IV_PROTO=10\n") && pi.contains("IV_CIPHERS=AES-256-GCM\n"));
    assert!(!pi.contains("COMP") && !pi.contains("LZO"));
    assert!(pi.ends_with("\n\0"));
}

#[test]
fn server_key_method_2_needs_all_four_strings() {
    let mut m = vec![0, 0, 0, 0, 2];
    m.extend_from_slice(&[0; 64]);
    m.extend_from_slice(&[0, 2, b'x', 0, 0, 0, 0, 0]);
    assert_eq!(server_key_method_2_len(&m).unwrap(), None);
    m.extend_from_slice(&[0, 0]);
    assert_eq!(server_key_method_2_len(&m).unwrap(), Some(m.len()));
    m[4] = 1;
    assert!(server_key_method_2_len(&m).is_err());
}

#[test]
fn sanitize_keeps_printable_ascii() {
    assert_eq!(sanitize("a\nb\u{e9}c\x7f"), "abc");
    assert_eq!(sanitize(&"z".repeat(500)).len(), 128);
}

/// Before the server has authenticated, a TLS alert may be forged by an on-path
/// attacker, so it must not end the session without a retry.
#[test]
fn alert_before_server_authentication_is_retryable() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let now = Instant::now();
    let hello = c.poll_transmit(now).unwrap().unwrap();
    let local = ControlPacket::decode(&hello).unwrap().session_id;
    let sid = [0x42; 8];
    c.handle_datagram(
        &raw(HARD_RESET_SERVER_V2, sid, &[0], Some(local), Some(0)),
        now,
    )
    .unwrap();
    // Plaintext fatal handshake_failure alert record.
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    let err = c
        .handle_datagram(&raw_with(CONTROL_V1, sid, &[], None, Some(1), &alert), now)
        .unwrap_err();
    assert!(
        matches!(&err, VpnError::Handshake(m) if m.contains("before the server was authenticated")),
        "{err:?}"
    );
}

#[test]
fn alert_after_the_handshake_stays_terminal() {
    let alert = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
    assert!(matches!(tls_error(alert, false), VpnError::Rejected(_)));
}
