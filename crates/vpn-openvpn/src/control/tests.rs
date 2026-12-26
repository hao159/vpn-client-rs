use std::time::{Duration, Instant};

use rustls::ProtocolVersion;
use rustls::version::{TLS12, TLS13};
use vpn_core::{LegacyReporter, VpnError};

use super::rekey::{HAND_WINDOW, TRAN_WINDOW};
use super::*;
use crate::data::{DataChannel, DataKeys, RENEGOTIATE_AT_PACKET_ID};
use crate::testing::{Pki, TestServer, run_handshake};
use crate::wire::{ACK_V1, ControlPacket};

fn client(pki: &Pki) -> ControlChannel {
    ControlChannel::new(
        pki.client_config(),
        "127.0.0.1".parse().unwrap(),
        ControlAuth::none(),
    )
    .unwrap()
}

fn handshake(versions: &[&'static rustls::SupportedProtocolVersion], drop_every: u32) {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(versions, None));
    run_handshake(&mut c, &mut s, drop_every, 500).unwrap();
    let est = c.take_established().unwrap();
    assert_eq!(est.push.address, "10.208.0.2/24".parse().unwrap());
    assert_eq!(est.push.peer_id, Some(3));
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

#[test]
fn handshake_signed_by_another_key_is_refused_for_good() {
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let pki = Pki::new();
        let thief = pki.ca.server();
        let mut c = client(&pki);
        let mut s = TestServer::new(pki.server_config(versions, Some(&thief)));
        let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
        expect_rejected(err, "BadSignature");
        assert!(s.keys.is_none());
    }
}

#[test]
fn tls12_server_without_ems_is_refused_for_good() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(pki.server_config(&[&TLS12], None));
    s.strip_ems = true;
    let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
    expect_rejected(err, "ExtendedMasterSecret");
}

#[test]
fn server_from_other_ca_is_refused_for_good() {
    let pki = Pki::new();
    let other = Pki::new();
    let mut c = client(&pki);
    let mut s = TestServer::new(other.server_config(&[&TLS13], None));
    let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
    // Both test CAs share a subject name, so webpki finds the wrong issuer and fails
    // on its signature; a differently named CA fails with UnknownIssuer.
    expect_rejected(err, "invalid peer certificate");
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
fn halt_during_connect_is_terminal_and_restart_retryable() {
    for (msg, terminal) in [("HALT", true), ("RESTART,server shutting down", false)] {
        let pki = Pki::new();
        let mut c = client(&pki);
        let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
        s.push_reply = msg.to_owned();
        let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
        let as_expected = match err {
            VpnError::Rejected(_) => terminal,
            VpnError::Handshake(_) => !terminal,
            _ => false,
        };
        assert!(as_expected, "{msg}: {err:?}");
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
fn only_the_first_malformed_push_reply_is_a_warning() {
    let (mut c, mut s, now) = established();
    for _ in 0..3 {
        s.send_text("PUSH_REPLY,auth-token");
        deliver(&mut c, &mut s, now).unwrap();
    }
    assert_eq!(c.drops().push_malformed, 3);
    assert!(c.is_established());
}

/// On a thread of its own, because the failure is a loop that never ends.
#[test]
fn data_after_close_notify_loses_the_tunnel() {
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut c, mut s, now) = established();
        s.send_after_close_notify();
        done.send(deliver(&mut c, &mut s, now)).unwrap();
    });
    let result = wait
        .recv_timeout(Duration::from_secs(20))
        .expect("the client takes the message and returns");
    assert!(matches!(result, Err(VpnError::TunnelLost(_))), "{result:?}");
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

/// A server renegotiation starts with message 0 of the next key id; any other soft
/// reset is dropped without ending the tunnel.
#[test]
fn soft_reset_other_than_message_zero_is_dropped() {
    let (mut c, s, now) = established();
    assert!(
        !c.handle_datagram(&raw(SOFT_RESET_V1, s.sid, &[], None, Some(9)), now)
            .unwrap()
    );
    assert_eq!(c.drops().unknown_key, 1);
    assert_eq!(c.pending_key_id(), None);
    assert!(c.is_established());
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
        matches!(deliver(&mut c, &mut s, now), Err(VpnError::TunnelLost(m)) if m.contains("exceeds"))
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
    let (m, sent_token) = key_method_2(None, &[9; 112], OCC_OPTIONS);
    assert!(!sent_token);
    assert_eq!(&m[..5], &[0, 0, 0, 0, 2]);
    assert_eq!(m[5..5 + 112], [9; 112]);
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
fn server_key_method_2_ends_with_the_record_after_a_whole_string() {
    let mut m = vec![0, 0, 0, 0, 2];
    m.extend_from_slice(&[0; 64]);
    assert_eq!(server_key_method_2_len(&m).unwrap(), None, "no options");
    m.extend_from_slice(&[0, 2, b'x']);
    assert_eq!(server_key_method_2_len(&m).unwrap(), None, "cut options");
    m.push(0);
    assert_eq!(server_key_method_2_len(&m).unwrap(), Some(m.len()));
    m.push(0);
    assert_eq!(server_key_method_2_len(&m).unwrap(), None, "cut length");
    m.extend_from_slice(&[0, 0, 0, 0, 0]);
    let whole = m.len();
    m.extend_from_slice(b"PUSH");
    assert_eq!(server_key_method_2_len(&m).unwrap(), Some(whole));
    m[4] = 1;
    assert!(server_key_method_2_len(&m).is_err());
}

#[test]
fn sanitize_keeps_printable_ascii() {
    assert_eq!(sanitize("a\nb\u{e9}c\x7f"), "abc");
    assert_eq!(sanitize(&"z".repeat(500)).len(), 128);
}

/// The first error of a client whose server answers its ClientHello with a fatal `alert`.
fn error_after_alert(alert: u8) -> VpnError {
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
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alert];
    c.handle_datagram(&raw_with(CONTROL_V1, sid, &[], None, Some(1), &alert), now)
        .unwrap_err()
}

/// A general alert during the handshake says nothing about the credentials.
#[test]
fn a_general_alert_during_the_handshake_is_retryable() {
    let handshake_failure = 40;
    let err = error_after_alert(handshake_failure);
    assert!(
        matches!(&err, VpnError::Handshake(m) if m.contains("before the server was authenticated")),
        "{err:?}"
    );
}

/// bad_certificate, unsupported, revoked, expired, unknown, unknown_ca, access_denied and
/// certificate_required would refuse our certificate. In answer to the ClientHello, which
/// carries none, anyone on the path can have sent them.
#[test]
fn an_alert_before_the_server_hello_is_retryable() {
    for alert in [42, 43, 44, 45, 46, 48, 49, 116] {
        let err = error_after_alert(alert);
        assert!(matches!(err, VpnError::Handshake(_)), "{alert}: {err:?}");
    }
}

/// After the ServerHello as well, unless it chose TLS 1.2: a TLS 1.3 client sends its
/// certificate only as its handshake ends.
#[test]
fn a_server_hello_shows_that_our_certificate_was_seen_only_with_tls12() {
    for (version, stage) in [(&TLS13, TlsStage::Opening), (&TLS12, TlsStage::Handshaking)] {
        let pki = Pki::new();
        let name = "127.0.0.1".try_into().unwrap();
        let mut tls = ClientConnection::new(pki.client_config(), name).unwrap();
        assert!(TlsStage::of(&tls) == TlsStage::Opening);
        let mut server =
            rustls::ServerConnection::new(pki.server_config(&[version], None)).unwrap();
        let mut wire = Vec::new();
        tls.write_tls(&mut wire).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let mut answer = Vec::new();
        server.write_tls(&mut answer).unwrap();
        // Only the record with the ServerHello.
        let end = 5 + usize::from(u16::from_be_bytes([answer[3], answer[4]]));
        tls.read_tls(&mut &answer[..end]).unwrap();
        tls.process_new_packets().unwrap();
        assert_eq!(tls.protocol_version(), Some(version.version));
        assert!(TlsStage::of(&tls) == stage, "{:?}", version.version);
    }
}

#[test]
fn an_alert_about_our_certificate_is_an_authentication_failure_until_it_is_authenticated() {
    let refused = || rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRevoked);
    let during = tls_error(refused(), TlsStage::Handshaking);
    assert!(matches!(during, VpnError::AuthenticationFailed(_)));
    let after = tls_error(refused(), TlsStage::Done);
    assert!(matches!(after, VpnError::Rejected(_)));
    // A certificate of the server that we refuse stays final.
    let server = rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked);
    let ours = tls_error(server, TlsStage::Handshaking);
    assert!(matches!(ours, VpnError::Rejected(_)));
}

#[test]
fn alert_after_the_handshake_stays_terminal() {
    let alert = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
    assert!(matches!(
        tls_error(alert, TlsStage::Done),
        VpnError::Rejected(_)
    ));
}

const SEC: Duration = Duration::from_secs(1);

/// Established client and server with the client's renegotiation timers set first.
fn established_with(timers: RekeyTimers) -> (ControlChannel, TestServer, Instant) {
    let pki = Pki::new();
    let mut c = client(&pki);
    c.set_rekey_timers(timers);
    let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
    let now = run_handshake(&mut c, &mut s, 0, 100).unwrap();
    c.take_established().unwrap();
    (c, s, now)
}

/// No client timer: only the server or the test starts renegotiations.
fn no_client_timer() -> RekeyTimers {
    RekeyTimers::new(Duration::ZERO)
}

/// Runs the client's timers at `now`, then exchanges datagrams both ways until neither
/// side has anything to send.
fn exchange(c: &mut ControlChannel, s: &mut TestServer, now: Instant) -> Result<(), VpnError> {
    c.handle_timeout(now)?;
    for _ in 0..200 {
        let mut idle = true;
        while let Some(d) = c.poll_transmit(now)? {
            idle = false;
            s.handle(&d).expect("server rejected a client datagram");
        }
        while let Some(d) = s.poll_transmit(now) {
            idle = false;
            c.handle_datagram(&d, now)?;
        }
        if idle {
            return Ok(());
        }
    }
    panic!("the exchange did not settle");
}

/// Key events so far as (kind, key id); every installed key must equal the server's.
fn key_events(c: &mut ControlChannel, s: &TestServer) -> Vec<(&'static str, u8)> {
    std::iter::from_fn(|| c.poll_key_event())
        .map(|e| match e {
            KeyEvent::Install { key_id, keys } => {
                let server = s.keys_for(key_id).expect("the server has the key");
                assert_eq!(**keys, **server, "both sides export the same EKM");
                ("install", key_id)
            }
            KeyEvent::Switch { key_id } => ("switch", key_id),
            KeyEvent::Retire { key_id } => ("retire", key_id),
        })
        .collect()
}

/// Applies key events to a data channel, as the driver does.
fn apply(c: &mut ControlChannel, data: &mut DataKeys) {
    while let Some(e) = c.poll_key_event() {
        match e {
            KeyEvent::Install { key_id, keys } => data.install(key_id, &keys),
            KeyEvent::Switch { key_id } => data.switch_to(key_id),
            KeyEvent::Retire { key_id } => data.retire(key_id),
        }
    }
}

fn soft_reset(sid: SessionId, key_id: u8, message_id: u32) -> Vec<u8> {
    let mut out = Vec::new();
    ControlPacket {
        opcode: SOFT_RESET_V1,
        key_id,
        session_id: sid,
        acks: Vec::new(),
        ack_session_id: None,
        message_id: Some(message_id),
        payload: Vec::new(),
    }
    .encode(&mut out);
    out
}

#[test]
fn server_started_renegotiation_replaces_the_key() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    assert_eq!(s.start_renegotiation(), 1);
    exchange(&mut c, &mut s, t0).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    assert_eq!(
        (c.current_key_id(), c.lame_duck_key_id(), c.pending_key_id()),
        (1, Some(0), None)
    );
    assert!(c.is_established());
    // Sending moves to the new key one hand-window after the start.
    exchange(&mut c, &mut s, t0 + HAND_WINDOW - SEC).unwrap();
    assert!(key_events(&mut c, &s).is_empty());
    exchange(&mut c, &mut s, t0 + HAND_WINDOW).unwrap();
    assert_eq!(key_events(&mut c, &s), [("switch", 1)]);
    // The old key is retired tran-window after the start.
    exchange(&mut c, &mut s, t0 + TRAN_WINDOW - SEC).unwrap();
    assert!(key_events(&mut c, &s).is_empty());
    exchange(&mut c, &mut s, t0 + TRAN_WINDOW).unwrap();
    assert_eq!(key_events(&mut c, &s), [("retire", 0)]);
    assert_eq!(c.lame_duck_key_id(), None);
    assert_eq!(c.next_timeout(), None, "nothing left to do");
}

#[test]
fn client_starts_a_renegotiation_when_reneg_sec_elapses() {
    let (mut c, mut s, t0) = established_with(RekeyTimers::new(100 * SEC));
    exchange(&mut c, &mut s, t0 + 99 * SEC).unwrap();
    assert_eq!(c.pending_key_id(), None);
    assert_eq!(c.next_timeout(), Some(t0 + 100 * SEC));
    let t1 = t0 + 100 * SEC;
    c.handle_timeout(t1).unwrap();
    assert_eq!(c.pending_key_id(), Some(1));
    let d = c.poll_transmit(t1).unwrap().unwrap();
    let p = ControlPacket::decode(&d).unwrap();
    assert_eq!(
        (p.opcode, p.key_id, p.message_id, p.session_id),
        (SOFT_RESET_V1, 1, Some(0), c.local_sid)
    );
    s.handle(&d).unwrap();
    exchange(&mut c, &mut s, t1).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    assert_eq!(s.renegotiated.len(), 1);
    // The switch comes min(hand-window, reneg-sec / 2) = 50 s after the start.
    exchange(&mut c, &mut s, t1 + 49 * SEC).unwrap();
    assert!(key_events(&mut c, &s).is_empty());
    exchange(&mut c, &mut s, t1 + 50 * SEC).unwrap();
    assert_eq!(key_events(&mut c, &s), [("switch", 1)]);
}

#[test]
fn eight_renegotiations_wrap_the_key_id_from_seven_to_one() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    let mut now = t0;
    let mut current = Vec::new();
    let mut events = Vec::new();
    for round in 0..8 {
        now += 10 * SEC;
        if round % 2 == 0 {
            s.start_renegotiation();
        } else {
            c.request_renegotiation(now).unwrap();
        }
        exchange(&mut c, &mut s, now).unwrap();
        current.push(c.current_key_id());
        events.extend(key_events(&mut c, &s));
    }
    assert_eq!(current, [1, 2, 3, 4, 5, 6, 7, 1]);
    // Each new key retires the lame duck before it, so at most two keys are live.
    let mut expected = vec![("install", 1)];
    for (old, new) in [(0, 2), (1, 3), (2, 4), (3, 5), (4, 6), (5, 7), (6, 1)] {
        expected.extend([("retire", old), ("install", new)]);
    }
    assert_eq!(events, expected);
    assert_eq!(c.lame_duck_key_id(), Some(7));
}

#[test]
fn old_key_packets_open_until_tran_window_ends() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    let first = s.keys.as_ref().unwrap().clone();
    let mut data = DataKeys::new(&first, Some(3), true);
    let mut server_old = DataChannel::new(&first, Some(3), false);
    s.start_renegotiation();
    exchange(&mut c, &mut s, t0).unwrap();
    apply(&mut c, &mut data);
    let mut out = Vec::new();
    server_old.seal(b"old", &mut out).unwrap();
    assert!(data.open(&out, t0 + TRAN_WINDOW - SEC).is_ok());
    exchange(&mut c, &mut s, t0 + TRAN_WINDOW).unwrap();
    apply(&mut c, &mut data);
    server_old.seal(b"late", &mut out).unwrap();
    assert_eq!(
        data.open(&out, t0 + TRAN_WINDOW),
        Err(crate::data::DropReason::Header)
    );
    let mut server_new = DataChannel::for_key(1, s.keys_for(1).unwrap(), Some(3), false);
    server_new.seal(b"new", &mut out).unwrap();
    assert!(data.open(&out, t0 + TRAN_WINDOW).is_ok());
}

#[test]
fn failed_renegotiation_keeps_the_old_key_until_it_expires() {
    let (mut c, mut s, t0) = established_with(RekeyTimers::new(100 * SEC));
    s.ignore_renegotiation = true;
    let start = t0 + 100 * SEC;
    let mut now = start;
    let mut attempts = 0;
    let mut running = false;
    let err = loop {
        if let Err(e) = exchange(&mut c, &mut s, now) {
            break e;
        }
        match c.pending_key_id() {
            Some(id) => {
                assert_eq!(id, 1, "an unanswered key id is offered again");
                attempts += u32::from(!running);
                running = true;
            }
            None => running = false,
        }
        assert_eq!(c.current_key_id(), 0);
        assert!(c.is_established());
        now += 10 * SEC;
        assert!(now <= start + TRAN_WINDOW, "the key outlived tran-window");
    };
    assert!(
        matches!(&err, VpnError::TunnelLost(m) if m.contains("tran-window")),
        "{err:?}"
    );
    assert_eq!(now, start + TRAN_WINDOW);
    // One attempt per two hand-windows: an attempt, then a hand-window of rest.
    assert!(attempts >= 20, "{attempts}");
    assert!(key_events(&mut c, &s).is_empty(), "no key was replaced");
}

#[test]
fn failed_renegotiation_is_retried_and_can_succeed() {
    let (mut c, mut s, t0) = established_with(RekeyTimers::new(100 * SEC));
    s.ignore_renegotiation = true;
    let start = t0 + 100 * SEC;
    exchange(&mut c, &mut s, start).unwrap();
    exchange(&mut c, &mut s, start + HAND_WINDOW).unwrap();
    assert_eq!(c.pending_key_id(), None);
    s.ignore_renegotiation = false;
    exchange(&mut c, &mut s, start + 2 * HAND_WINDOW).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    // The old key dies tran-window after the first attempt, not the successful one.
    exchange(&mut c, &mut s, start + TRAN_WINDOW).unwrap();
    assert!(key_events(&mut c, &s).contains(&("retire", 0)));
}

#[test]
fn replayed_or_unexpected_soft_resets_are_ignored() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    s.start_renegotiation();
    let reset = s.poll_transmit(t0).unwrap();
    c.handle_datagram(&reset, t0).unwrap();
    exchange(&mut c, &mut s, t0).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    let t1 = t0 + SEC;
    // The replayed reset is a duplicate on key 1: acknowledged again, nothing restarts.
    assert!(!c.handle_datagram(&reset, t1).unwrap());
    assert_eq!((c.current_key_id(), c.pending_key_id()), (1, None));
    let ack = ControlPacket::decode(&c.poll_transmit(t1).unwrap().unwrap()).unwrap();
    assert_eq!((ack.opcode, ack.key_id, ack.acks), (ACK_V1, 1, vec![0]));
    // Not the next key id, not message 0, or key id 0: dropped.
    let before = c.drops();
    for (key_id, id) in [(3, 0), (2, 5), (0, 0)] {
        assert!(
            !c.handle_datagram(&soft_reset(s.sid, key_id, id), t1)
                .unwrap()
        );
    }
    let after = c.drops();
    assert_eq!(after.unknown_key - before.unknown_key, 2);
    assert_eq!(after.malformed - before.malformed, 1);
    assert_eq!(c.pending_key_id(), None);
    assert!(c.poll_transmit(t1).unwrap().is_none());
    assert!(key_events(&mut c, &s).is_empty());
}

#[test]
fn simultaneous_starts_merge_into_one_key() {
    let (mut c, mut s, t0) = established_with(RekeyTimers::new(100 * SEC));
    let t1 = t0 + 100 * SEC;
    c.handle_timeout(t1).unwrap();
    assert_eq!(s.start_renegotiation(), 1);
    // Both soft resets are on the wire before either side sees the other's.
    let from_client: Vec<_> = std::iter::from_fn(|| c.poll_transmit(t1).unwrap()).collect();
    let from_server: Vec<_> = std::iter::from_fn(|| s.poll_transmit(t1)).collect();
    for d in &from_server {
        c.handle_datagram(d, t1).unwrap();
    }
    for d in &from_client {
        s.handle(d).unwrap();
    }
    exchange(&mut c, &mut s, t1).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    assert_eq!(s.renegotiated.len(), 1);
    // Both sides expect key id 2 next.
    assert_eq!(s.start_renegotiation(), 2);
    exchange(&mut c, &mut s, t1 + SEC).unwrap();
    assert_eq!(key_events(&mut c, &s), [("retire", 0), ("install", 2)]);
}

#[test]
fn server_started_renegotiation_restarts_the_client_timer() {
    let (mut c, mut s, t0) = established_with(RekeyTimers::new(100 * SEC));
    let t1 = t0 + 90 * SEC;
    s.start_renegotiation();
    exchange(&mut c, &mut s, t1).unwrap();
    assert_eq!(c.current_key_id(), 1);
    // The first key's timer would have fired at t0 + 100 s; the new key's counts from t1.
    exchange(&mut c, &mut s, t0 + 100 * SEC).unwrap();
    assert_eq!(c.pending_key_id(), None);
    exchange(&mut c, &mut s, t1 + 99 * SEC).unwrap();
    assert_eq!(c.pending_key_id(), None);
    c.handle_timeout(t1 + 100 * SEC).unwrap();
    assert_eq!(c.pending_key_id(), Some(2));
}

#[test]
fn packet_id_trigger_starts_one_renegotiation() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    let mut data = DataKeys::new(s.keys.as_ref().unwrap(), Some(3), true);
    data.set_next_packet_id(RENEGOTIATE_AT_PACKET_ID);
    let mut out = Vec::new();
    data.seal(b"x", &mut out).unwrap();
    assert!(data.wants_renegotiation());
    c.request_renegotiation(t0).unwrap();
    c.request_renegotiation(t0).unwrap();
    assert_eq!(c.pending_key_id(), Some(1));
    exchange(&mut c, &mut s, t0).unwrap();
    apply(&mut c, &mut data);
    assert_eq!(c.current_key_id(), 1);
    assert!(!data.wants_renegotiation());
}

#[test]
fn renegotiation_is_not_started_before_the_session_is_established() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let now = Instant::now();
    c.request_renegotiation(now).unwrap();
    assert_eq!(c.pending_key_id(), None);
    c.handle_timeout(now + TRAN_WINDOW).unwrap();
    assert_eq!(c.pending_key_id(), None);
}

/// A TLS failure on the renegotiation's key ends that attempt only.
#[test]
fn tls_failure_during_renegotiation_keeps_the_current_key() {
    let (mut c, s, t0) = established_with(no_client_timer());
    c.handle_datagram(&soft_reset(s.sid, 1, 0), t0).unwrap();
    assert_eq!(c.pending_key_id(), Some(1));
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    let mut d = Vec::new();
    ControlPacket {
        opcode: CONTROL_V1,
        key_id: 1,
        session_id: s.sid,
        acks: Vec::new(),
        ack_session_id: None,
        message_id: Some(1),
        payload: alert.to_vec(),
    }
    .encode(&mut d);
    assert!(!c.handle_datagram(&d, t0).unwrap());
    assert_eq!((c.current_key_id(), c.pending_key_id()), (0, None));
    assert!(c.is_established());
}

#[test]
fn renegotiation_over_tls12_replaces_the_key() {
    let pki = Pki::new();
    let mut c = client(&pki);
    c.set_rekey_timers(no_client_timer());
    let mut s = TestServer::new(pki.server_config(&[&TLS12], None));
    let t0 = run_handshake(&mut c, &mut s, 0, 100).unwrap();
    c.take_established().unwrap();
    s.start_renegotiation();
    exchange(&mut c, &mut s, t0).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    assert_eq!(c.current_key_id(), 1);
}

/// A server older than TLS-EKM key derivation: its push does not mention it.
fn old_server(pki: &Pki) -> TestServer {
    let mut s = TestServer::new(pki.server_config(&[&TLS12], None));
    s.push_reply =
        crate::testing::PUSH_REPLY.replace(",protocol-flags cc-exit tls-ekm dyn-tls-crypt", "");
    assert!(!s.push_reply.contains("tls-ekm"));
    s
}

#[test]
fn a_server_without_tls_ekm_is_refused_unless_its_own_opt_in_is_set() {
    let pki = Pki::new();
    // The other opt-in does not imply this one.
    for policy in [
        SecurityPolicy::STRICT,
        SecurityPolicy::STRICT.allow(LegacyMechanism::OpenVpnTls12WithoutEms),
    ] {
        let mut c = client(&pki);
        c.set_security_policy(policy, reporter());
        let err = run_handshake(&mut c, &mut old_server(&pki), 0, 100)
            .err()
            .unwrap();
        expect_rejected(err, "openvpn-tls1-prf-data-keys");
    }
}

fn reporter() -> LegacyReporter {
    LegacyReporter::new(tokio::sync::mpsc::channel(8).0)
}

#[test]
fn allowed_prf_keys_match_the_server_through_renegotiations_and_are_reported() {
    let pki = Pki::new();
    let mut c = client(&pki);
    c.set_rekey_timers(no_client_timer());
    let legacy = reporter();
    c.set_security_policy(
        SecurityPolicy::STRICT.allow(LegacyMechanism::OpenVpnTls1PrfDataKeys),
        legacy.clone(),
    );
    let mut s = old_server(&pki);
    let mut now = run_handshake(&mut c, &mut s, 5, 200).unwrap();
    let est = c.take_established().unwrap();
    assert_eq!(legacy.used(), [LegacyMechanism::OpenVpnTls1PrfDataKeys]);
    assert_eq!(Some(&est.keys), s.keys.as_ref());
    let mut previous = est.keys;
    for _ in 0..3 {
        let key_id = s.start_renegotiation();
        exchange(&mut c, &mut s, now).unwrap();
        let event = c.poll_key_event();
        let Some(KeyEvent::Install {
            key_id: installed,
            keys,
        }) = event
        else {
            panic!("no key installed")
        };
        assert_eq!(installed, key_id);
        assert_eq!(Some(&*keys), s.keys_for(key_id));
        assert_ne!(*keys, previous, "every renegotiation has fresh keys");
        previous = *keys;
        now += TRAN_WINDOW;
        exchange(&mut c, &mut s, now).unwrap();
        while c.poll_key_event().is_some() {}
    }
}

#[test]
fn a_cipher_named_only_in_the_options_needs_the_prf_opt_in_and_our_cipher() {
    const OURS: &str = "V4,dev-type tun,cipher AES-256-GCM,auth [null-digest],tls-server";
    let pki = Pki::new();
    let prf = SecurityPolicy::STRICT.allow(LegacyMechanism::OpenVpnTls1PrfDataKeys);
    let connect = |policy, options, ekm: bool| {
        let mut c = client(&pki);
        c.set_security_policy(policy, reporter());
        let mut s = old_server(&pki);
        s.options = options;
        s.short_key_method = true;
        s.push_reply = s.push_reply.replace(",cipher AES-256-GCM", "");
        if ekm {
            s.push_reply.push_str(",key-derivation tls-ekm");
        }
        run_handshake(&mut c, &mut s, 0, 100)
            .map(|_| c.take_established().unwrap().keys == s.keys.unwrap())
    };
    assert!(connect(prf, OURS, false).unwrap());
    expect_rejected(
        connect(SecurityPolicy::STRICT, OURS, false).unwrap_err(),
        "openvpn-tls1-prf-data-keys",
    );
    // A server that takes TLS-EKM negotiates, so it must push the cipher.
    expect_rejected(
        connect(prf, OURS, true).unwrap_err(),
        "pushed no data-channel cipher",
    );
    for other in [
        "V4,dev-type tun,tls-server",
        "V4,cipher BF-CBC,tls-server",
        "V4,cipher AES-256-GCM,cipher BF-CBC",
        "V4,cipher AES-256-GCM2",
    ] {
        expect_rejected(
            connect(prf, other, false).unwrap_err(),
            "pushed no data-channel cipher",
        );
    }
}

#[test]
fn a_modern_server_keeps_tls_ekm_when_legacy_mechanisms_are_allowed() {
    let pki = Pki::new();
    for version in [&TLS12, &TLS13] {
        let mut c = client(&pki);
        let legacy = reporter();
        c.set_security_policy(
            SecurityPolicy::STRICT
                .allow(LegacyMechanism::OpenVpnTls1PrfDataKeys)
                .allow(LegacyMechanism::OpenVpnTls12WithoutEms),
            legacy.clone(),
        );
        let mut s = TestServer::new(pki.server_config(&[version], None));
        run_handshake(&mut c, &mut s, 0, 100).unwrap();
        let est = c.take_established().unwrap();
        assert_eq!(legacy.used(), [], "nothing legacy was used");
        assert_eq!(Some(&est.keys), s.keys.as_ref());
    }
}

/// A server-started renegotiation that the server then abandons: its soft reset reaches
/// the client, nothing else on that key does.
fn abandoned_server_renegotiation(timers: RekeyTimers) -> (ControlChannel, TestServer, Instant) {
    let (mut c, mut s, t0) = established_with(timers);
    s.ignore_renegotiation = true;
    let start = t0 + 10 * SEC;
    c.handle_datagram(&soft_reset(s.sid, 1, 0), start).unwrap();
    exchange(&mut c, &mut s, start).unwrap();
    assert_eq!(c.pending_key_id(), Some(1));
    exchange(&mut c, &mut s, start + HAND_WINDOW).unwrap();
    assert_eq!(c.pending_key_id(), None, "failed after hand-window");
    (c, s, start)
}

/// With the client timer disabled, or longer than tran-window, a failed renegotiation
/// is still retried once, one hand-window before the key expires.
#[test]
fn failed_renegotiation_is_retried_before_the_key_expires() {
    for reneg_sec in [Duration::ZERO, 7200 * SEC] {
        let (mut c, mut s, start) = abandoned_server_renegotiation(RekeyTimers::new(reneg_sec));
        let retry = start + TRAN_WINDOW - HAND_WINDOW;
        assert_eq!(c.next_timeout(), Some(retry), "{reneg_sec:?}");
        exchange(&mut c, &mut s, retry - SEC).unwrap();
        assert_eq!(c.pending_key_id(), None, "{reneg_sec:?}");
        exchange(&mut c, &mut s, retry).unwrap();
        // The server answered key 1 with its soft reset, so the next key id is 2.
        assert_eq!(c.pending_key_id(), Some(2), "{reneg_sec:?}");
        let err = exchange(&mut c, &mut s, start + TRAN_WINDOW).unwrap_err();
        assert!(matches!(err, VpnError::TunnelLost(_)), "{err:?}");
    }
}

/// A server that answers the retry saves the tunnel.
#[test]
fn retry_before_expiry_can_replace_the_key() {
    let (mut c, mut s, start) = abandoned_server_renegotiation(no_client_timer());
    s.ignore_renegotiation = false;
    // Move the test server past key id 1, as a server whose key 1 failed would be; the
    // client drops that stale soft reset as an unexpected key id.
    assert_eq!(s.start_renegotiation(), 1);
    exchange(&mut c, &mut s, start + TRAN_WINDOW - HAND_WINDOW).unwrap();
    let events = key_events(&mut c, &s);
    assert!(events.contains(&("install", 2)), "{events:?}");
    // A hand-window later sending moves to key 2, and the first key reaches its end.
    exchange(&mut c, &mut s, start + TRAN_WINDOW).unwrap();
    assert_eq!(key_events(&mut c, &s), [("switch", 2), ("retire", 0)]);
    assert!(c.is_established());
}

/// The first packet of another session of the server, which anyone can forge.
fn new_session() -> Vec<u8> {
    raw(HARD_RESET_SERVER_V2, [0x11; 8], &[], None, Some(0))
}

/// A server that gave this session up after a renegotiation of its own got no answer keeps
/// the data keys for an hour but answers nothing. The tunnel is lost after one hand-window,
/// also when a renegotiation of ours was already waiting for an answer.
#[test]
fn a_server_that_moved_on_to_another_session_loses_the_tunnel() {
    for waiting in [false, true] {
        let (mut c, _, t0) = established_with(no_client_timer());
        let start = t0 + HAND_WINDOW - SEC;
        if waiting {
            c.request_renegotiation(t0).unwrap();
        }
        c.handle_datagram(&new_session(), start).unwrap();
        let mut asked = 0;
        for i in 0..60 {
            let now = start + i * SEC;
            // The server repeats its offer; the first question still counts.
            c.handle_datagram(&new_session(), now).unwrap();
            c.handle_timeout(now).unwrap();
            while let Some(d) = c.poll_transmit(now).unwrap() {
                let p = ControlPacket::decode(&d).unwrap();
                asked += u32::from(p.opcode == CONTROL_V1 && p.message_id == Some(0));
            }
        }
        assert_eq!(asked, 30, "every other second");
        let err = c.handle_timeout(start + HAND_WINDOW).unwrap_err();
        assert!(
            matches!(&err, VpnError::TunnelLost(m) if m.contains("another session")),
            "{err:?}"
        );
    }
}

/// A forged reset costs one small packet per hand-window. It never ends the tunnel, not
/// even with a server that answers no renegotiation, and never makes the client start one,
/// which would send the password again.
#[test]
fn a_forged_server_reset_does_not_end_the_tunnel() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    s.ignore_renegotiation = true;
    let mut sent = 0;
    for i in 0..180 {
        let now = t0 + i * SEC;
        c.handle_datagram(&new_session(), now).unwrap();
        assert_eq!(c.pending_key_id(), None);
        c.handle_timeout(now).unwrap();
        while let Some(d) = c.poll_transmit(now).unwrap() {
            sent += 1;
            s.handle(&d).unwrap();
        }
        while let Some(d) = s.poll_transmit(now) {
            c.handle_datagram(&d, now).unwrap();
        }
    }
    assert_eq!(sent, 3);
    assert!(c.is_established());
}

/// After a failed attempt the packet-id trigger waits one hand-window too.
#[test]
fn packet_id_trigger_respects_the_retry_backoff() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    s.ignore_renegotiation = true;
    c.request_renegotiation(t0).unwrap();
    exchange(&mut c, &mut s, t0).unwrap();
    exchange(&mut c, &mut s, t0 + HAND_WINDOW).unwrap();
    assert_eq!(c.pending_key_id(), None);
    c.request_renegotiation(t0 + HAND_WINDOW + SEC).unwrap();
    assert_eq!(c.pending_key_id(), None, "held back");
    c.request_renegotiation(t0 + 2 * HAND_WINDOW).unwrap();
    assert_eq!(c.pending_key_id(), Some(1));
}

/// Garbage on the lame duck's key ends only the lame duck's control exchange; its data
/// keys stay until its end of life and the tunnel stays up.
#[test]
fn garbage_on_the_lame_duck_does_not_end_the_tunnel() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    s.start_renegotiation();
    exchange(&mut c, &mut s, t0).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    let next = u32::try_from(c.lame_duck.as_ref().unwrap().delivered).unwrap();
    // An application-data record that cannot decrypt.
    let record = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
    let mut d = Vec::new();
    ControlPacket {
        opcode: CONTROL_V1,
        key_id: 0,
        session_id: s.sid,
        acks: Vec::new(),
        ack_session_id: None,
        message_id: Some(next),
        payload: record.to_vec(),
    }
    .encode(&mut d);
    assert!(!c.handle_datagram(&d, t0 + SEC).unwrap());
    assert_eq!(c.drops().lame_duck_failed, 1);
    assert_eq!((c.current_key_id(), c.lame_duck_key_id()), (1, None));
    assert!(c.is_established());
    // Later packets on that key id are dropped; its data keys go at the end of life.
    assert!(!c.handle_datagram(&d, t0 + 2 * SEC).unwrap());
    assert_eq!(c.drops().unknown_key, 1);
    exchange(&mut c, &mut s, t0 + TRAN_WINDOW - SEC).unwrap();
    assert_eq!(key_events(&mut c, &s), [("switch", 1)]);
    exchange(&mut c, &mut s, t0 + TRAN_WINDOW).unwrap();
    assert_eq!(key_events(&mut c, &s), [("retire", 0)]);
}

/// Garbage on the current key, which anyone on path can inject without a static key,
/// takes the server's next message id, so that key's channel cannot recover. Once the
/// session is up this loses the tunnel, so a rebinding session reconnects instead of
/// failing for good.
#[test]
fn garbage_on_the_current_key_loses_the_tunnel() {
    let (mut c, s, t0) = established_with(no_client_timer());
    let next = u32::try_from(c.current.delivered).unwrap();
    let mut d = Vec::new();
    ControlPacket {
        opcode: CONTROL_V1,
        key_id: 0,
        session_id: s.sid,
        acks: Vec::new(),
        ack_session_id: None,
        message_id: Some(next),
        payload: vec![0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5],
    }
    .encode(&mut d);
    let err = c.handle_datagram(&d, t0).unwrap_err();
    assert!(
        matches!(&err, VpnError::TunnelLost(m) if m.contains("current key")),
        "{err:?}"
    );
}

/// The same garbage during the first handshake fails that attempt as a retryable
/// handshake error: no tunnel is up yet.
#[test]
fn garbage_during_the_first_handshake_stays_a_handshake_error() {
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
    let garbage = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
    let err = c
        .handle_datagram(
            &raw_with(CONTROL_V1, sid, &[], None, Some(1), &garbage),
            now,
        )
        .unwrap_err();
    assert!(matches!(err, VpnError::Handshake(_)), "{err:?}");
    assert!(!c.is_established());
}

/// Garbage after a server soft reset on `key_id`: a renegotiation the server answered,
/// then failed.
fn answered_then_failed_renegotiation(
    c: &mut ControlChannel,
    sid: SessionId,
    key_id: u8,
    now: Instant,
) {
    c.handle_datagram(&soft_reset(sid, key_id, 0), now).unwrap();
    assert_eq!(c.pending_key_id(), Some(key_id));
    let mut d = Vec::new();
    ControlPacket {
        opcode: CONTROL_V1,
        key_id,
        session_id: sid,
        acks: Vec::new(),
        ack_session_id: None,
        message_id: Some(1),
        payload: vec![0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5],
    }
    .encode(&mut d);
    assert!(!c.handle_datagram(&d, now).unwrap());
    assert_eq!(c.pending_key_id(), None);
}

/// Six failed renegotiations the server answered advance the key id all the way round;
/// the next one still skips the current key's id, and can then succeed.
#[test]
fn failed_renegotiations_never_reuse_a_live_key_id() {
    let (mut c, mut s, t0) = established_with(no_client_timer());
    s.start_renegotiation();
    exchange(&mut c, &mut s, t0).unwrap();
    assert!(key_events(&mut c, &s).contains(&("install", 1)));
    assert_eq!((c.current_key_id(), c.lame_duck_key_id()), (1, Some(0)));
    for key_id in 2..=7 {
        answered_then_failed_renegotiation(&mut c, s.sid, key_id, t0);
    }
    // A soft reset on the current key's id reaches the current key, not a new slot.
    c.handle_datagram(&soft_reset(s.sid, 1, 0), t0).unwrap();
    assert_eq!(c.pending_key_id(), None);
    let retry = t0 + HAND_WINDOW;
    c.request_renegotiation(retry).unwrap();
    assert_eq!(c.pending_key_id(), Some(2), "the next free key id");
    exchange(&mut c, &mut s, retry).unwrap();
    assert_eq!(c.current_key_id(), 2);
    assert!(key_events(&mut c, &s).contains(&("install", 2)));
}

/// Timers too large for the clock never fire instead of panicking.
#[test]
fn timers_beyond_the_clock_never_fire() {
    let timers = RekeyTimers {
        reneg: Some(Duration::MAX),
        hand_window: HAND_WINDOW,
        tran_window: Duration::MAX,
    };
    let (mut c, mut s, t0) = established_with(timers);
    assert_eq!(c.next_timeout(), None);
    s.start_renegotiation();
    exchange(&mut c, &mut s, t0).unwrap();
    assert_eq!(key_events(&mut c, &s), [("install", 1)]);
    exchange(&mut c, &mut s, t0 + 100 * TRAN_WINDOW).unwrap();
    assert_eq!(key_events(&mut c, &s), [("switch", 1)]);
    assert_eq!(c.lame_duck_key_id(), Some(0));
}

mod user_auth;
mod wrap;

/// MikroTik RouterOS answers the client reset with a `HARD_RESET_SERVER_V2` that carries
/// no acknowledgement and a separate `ACK_V1` for our message 0, in either order. The ACK
/// pins the session; TLS starts with the reset, also when it came first and, as over TCP,
/// only once.
#[test]
fn reset_acknowledged_by_a_separate_ack_pins_the_session() {
    let pki = Pki::new();
    for reset_first in [true, false] {
        let mut c = client(&pki);
        let now = Instant::now();
        let hello = c.poll_transmit(now).unwrap().unwrap();
        let local = ControlPacket::decode(&hello).unwrap().session_id;
        let sid = [0x42; 8];
        let bare_reset = raw(HARD_RESET_SERVER_V2, sid, &[], None, Some(0));
        let ack = raw(ACK_V1, sid, &[0], Some(local), None);
        if reset_first {
            // The reset alone proves nothing and does not pin.
            assert!(!c.handle_datagram(&bare_reset, now).unwrap());
            assert!(c.remote_sid.is_none());
            assert!(c.poll_transmit(now).unwrap().is_none());
            c.handle_datagram(&ack, now).unwrap();
        } else {
            c.handle_datagram(&ack, now).unwrap();
            // Only a reset is message 0: a control message in its place does not start TLS.
            let not_a_reset = raw(CONTROL_V1, sid, &[], None, Some(0));
            assert!(!c.handle_datagram(&not_a_reset, now).unwrap());
            assert!(c.poll_transmit(now).unwrap().is_none());
            c.handle_datagram(&bare_reset, now).unwrap();
        }
        assert_eq!(c.remote_sid, Some(sid));
        // We acknowledge the reset and start TLS on the pinned session.
        let mut acked = false;
        let mut client_hello = false;
        while let Some(d) = c.poll_transmit(now).unwrap() {
            let p = ControlPacket::decode(&d).unwrap();
            assert_eq!(p.ack_session_id.unwrap_or(sid), sid);
            acked |= p.acks.contains(&0);
            client_hello |= p.opcode == CONTROL_V1;
        }
        assert!(
            acked && client_hello,
            "acked {acked}, client hello {client_hello}"
        );
        assert_eq!(c.drops().foreign_session, 1);
    }
}

/// A reset of another session that came before the ACK starts nothing.
#[test]
fn an_early_reset_of_another_session_is_dropped() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let now = Instant::now();
    let hello = c.poll_transmit(now).unwrap().unwrap();
    let local = ControlPacket::decode(&hello).unwrap().session_id;
    let forged = raw(HARD_RESET_SERVER_V2, [6; 8], &[], None, Some(0));
    c.handle_datagram(&forged, now).unwrap();
    c.handle_datagram(&raw(ACK_V1, [0x42; 8], &[0], Some(local), None), now)
        .unwrap();
    assert_eq!(c.remote_sid, Some([0x42; 8]));
    assert!(c.poll_transmit(now).unwrap().is_none());
    assert_eq!(c.drops().foreign_session, 2);
}

/// An ACK can pin only when it acknowledges our reset: not another message, not
/// another session's, and not a packet that also claims a message id.
#[test]
fn ack_that_does_not_acknowledge_our_reset_does_not_pin() {
    let pki = Pki::new();
    let mut c = client(&pki);
    let now = Instant::now();
    let hello = c.poll_transmit(now).unwrap().unwrap();
    let local = ControlPacket::decode(&hello).unwrap().session_id;
    for p in [
        raw(ACK_V1, [3; 8], &[0], Some([9; 8]), None),
        raw(ACK_V1, [4; 8], &[1], Some(local), None),
        raw(CONTROL_V1, [5; 8], &[0], Some(local), Some(0)),
    ] {
        assert!(!c.handle_datagram(&p, now).unwrap());
    }
    assert!(c.remote_sid.is_none());
    assert_eq!(c.drops().foreign_session, 3);
}
