//! The control channel behind tls-crypt and tls-auth, against the test server's own
//! implementation of the wrapping.

use super::*;
use crate::config::{ControlAuthConfig, TlsAuthDigest};
use crate::control_auth::ControlAuth;
use crate::static_key::StaticKey;
use crate::static_key::tests::pem_of;
use crate::testing::{PUSH_REPLY, ServerWrap, ServerWrapMode};

#[derive(Debug, Clone, Copy)]
enum Wrapping {
    Crypt,
    Auth(TlsAuthDigest),
}

const ALL: [Wrapping; 4] = [
    Wrapping::Crypt,
    Wrapping::Auth(TlsAuthDigest::Sha1),
    Wrapping::Auth(TlsAuthDigest::Sha256),
    Wrapping::Auth(TlsAuthDigest::Sha512),
];

/// Deterministic static key material; `seed` tells two keys apart.
fn key_bytes(seed: u8) -> [u8; 256] {
    let mut k = [0u8; 256];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(seed);
    }
    k
}

/// The client side, from the key file text as a user would supply it.
fn client_auth(w: Wrapping, key: &[u8; 256]) -> ControlAuth {
    let key = StaticKey::from_pem(pem_of(key).as_bytes()).unwrap();
    let config = match w {
        Wrapping::Crypt => ControlAuthConfig::TlsCrypt(key),
        Wrapping::Auth(digest) => ControlAuthConfig::TlsAuth { key, digest },
    };
    ControlAuth::new(&config, 0x5000_0000)
}

fn server_wrap(w: Wrapping, key: &[u8; 256]) -> ServerWrap {
    let mode = match w {
        Wrapping::Crypt => ServerWrapMode::TlsCrypt,
        Wrapping::Auth(TlsAuthDigest::Sha1) => {
            ServerWrapMode::TlsAuth(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY)
        }
        Wrapping::Auth(TlsAuthDigest::Sha256) => ServerWrapMode::TlsAuth(ring::hmac::HMAC_SHA256),
        Wrapping::Auth(TlsAuthDigest::Sha512) => ServerWrapMode::TlsAuth(ring::hmac::HMAC_SHA512),
    };
    ServerWrap::new(mode, *key)
}

/// Client and server sharing one static key, without renegotiation timers.
fn pair(w: Wrapping) -> (ControlChannel, TestServer) {
    let pki = Pki::new();
    let key = key_bytes(7);
    let mut c = ControlChannel::new(
        pki.client_config(),
        "127.0.0.1".parse().unwrap(),
        client_auth(w, &key),
    )
    .unwrap();
    c.set_rekey_timers(no_client_timer());
    let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
    s.wrap = Some(server_wrap(w, &key));
    (c, s)
}

fn established_pair(w: Wrapping) -> (ControlChannel, TestServer, Instant) {
    let (mut c, mut s) = pair(w);
    let now = run_handshake(&mut c, &mut s, 0, 100).unwrap();
    let est = c.take_established().unwrap();
    assert_eq!(*est.keys, **s.keys.as_ref().unwrap(), "{w:?}");
    (c, s, now)
}

fn wrap_of(s: &TestServer) -> &ServerWrap {
    s.wrap.as_ref().unwrap()
}

fn no_auth_drops(c: &ControlChannel) {
    assert_eq!((c.drops().unauthenticated, c.drops().replayed), (0, 0));
}

/// One packet id sequence per direction spans the handshake and every renegotiation,
/// whichever side starts it: the server sees ids 1, 2, 3, ... with no restart.
#[test]
fn handshake_and_renegotiations_share_one_packet_id_sequence() {
    for w in ALL {
        let (mut c, mut s, t0) = established_pair(w);
        let after_handshake = wrap_of(&s).received_ids.len();
        assert_eq!(s.start_renegotiation(), 1);
        exchange(&mut c, &mut s, t0).unwrap();
        assert_eq!(key_events(&mut c, &s), [("install", 1)], "{w:?}");
        // Then the client starts one, once the first is in use.
        let t1 = t0 + HAND_WINDOW;
        exchange(&mut c, &mut s, t1).unwrap();
        c.request_renegotiation(t1).unwrap();
        exchange(&mut c, &mut s, t1).unwrap();
        assert_eq!(c.current_key_id(), 2, "{w:?}");
        assert!(key_events(&mut c, &s).contains(&("install", 2)), "{w:?}");

        let wrap = wrap_of(&s);
        let n = wrap.received_ids.len();
        assert!(n > after_handshake, "{w:?}");
        assert_eq!(
            wrap.received_ids,
            (1..=n as u32).collect::<Vec<_>>(),
            "{w:?}"
        );
        assert_eq!(wrap.rejected, 0, "{w:?}");
        // The server kept one sequence over all three key ids too, and the client
        // accepted every packet of it.
        let m = wrap.sent_ids.len() as u32;
        assert_eq!(wrap.sent_ids, (1..=m).collect::<Vec<_>>(), "{w:?}");
        no_auth_drops(&c);
    }
}

/// A lossy pipe: every retransmission is a new wrapped packet with a new packet id.
#[test]
fn wrapped_handshake_survives_loss() {
    for w in ALL {
        let (mut c, mut s) = pair(w);
        run_handshake(&mut c, &mut s, 3, 500).unwrap();
        assert!(c.take_established().is_some(), "{w:?}");
        assert_eq!(wrap_of(&s).rejected, 0, "{w:?}");
        no_auth_drops(&c);
    }
}

/// Datagrams wrapped with another static key, or not wrapped at all.
fn forgeries(w: Wrapping, packet: &[u8]) -> [Vec<u8>; 2] {
    let mut other = server_wrap(w, &key_bytes(8));
    [packet.to_vec(), other.wrap(packet)]
}

/// Datagrams dropped before decoding: too short for the wrapping, or failing it.
fn dropped_unverified(c: &ControlChannel) -> u64 {
    c.drops().malformed + c.drops().unauthenticated
}

/// Forged resets never reach the channel: before the server session is pinned, a forged
/// `HARD_RESET_SERVER_V2` pins nothing; once established, a forged `SOFT_RESET_V1`
/// opens no renegotiation. The same soft reset wrapped with the right key does.
#[test]
fn forged_resets_without_the_static_key_are_dropped() {
    for w in ALL {
        let (mut c, mut s) = pair(w);
        let now = Instant::now();
        let hello = c.poll_transmit(now).unwrap().unwrap();
        let local: SessionId = hello[1..9].try_into().unwrap();
        let reset = raw(HARD_RESET_SERVER_V2, [0x42; 8], &[0], Some(local), Some(0));
        for forged in forgeries(w, &reset) {
            assert!(!c.handle_datagram(&forged, now).unwrap());
        }
        // The unwrapped forgery is too short to carry the wrapping.
        assert_eq!(dropped_unverified(&c), 2, "{w:?}");
        assert_eq!(c.drops().unauthenticated, 1, "{w:?}");
        assert_eq!(c.drops().foreign_session, 0, "{w:?}");
        s.handle(&hello).unwrap();
        run_handshake(&mut c, &mut s, 0, 100).unwrap();
        assert!(c.is_established(), "the real server was pinned: {w:?}");

        let soft = soft_reset(s.sid, 1, 0);
        for forged in forgeries(w, &soft) {
            assert!(!c.handle_datagram(&forged, now).unwrap());
        }
        assert_eq!(dropped_unverified(&c), 4, "{w:?}");
        assert_eq!(c.drops().unknown_key, 0, "{w:?}");
        assert_eq!(c.pending_key_id(), None, "{w:?}");
        let genuine = s.wrap.as_mut().unwrap().wrap(&soft);
        c.handle_datagram(&genuine, now).unwrap();
        assert_eq!(c.pending_key_id(), Some(1), "{w:?}");
        assert!(c.is_established());
    }
}

/// A datagram with a bad tag is dropped before the replay window and the reliability
/// layer: it is not acknowledged, and the genuine datagram with the same packet id is
/// still accepted afterwards. A replay of an accepted datagram is dropped too, and not
/// even acknowledged again.
#[test]
fn tampered_datagrams_reach_neither_the_replay_window_nor_the_reliability_layer() {
    for w in ALL {
        let (mut c, mut s, now) = established_pair(w);
        while c.poll_transmit(now).unwrap().is_some() {}
        s.send_text(PUSH_REPLY);
        let genuine = s.poll_transmit(now).unwrap();
        assert!(s.poll_transmit(now).is_none());
        let tag_at = 9 + if matches!(w, Wrapping::Crypt) { 8 } else { 0 };
        let pid_at = 9 + if matches!(w, Wrapping::Crypt) { 0 } else { 20 };
        for i in [
            1,
            pid_at,
            pid_at + 5,
            tag_at,
            tag_at + 19,
            genuine.len() - 1,
        ] {
            let mut bad = genuine.clone();
            bad[i] ^= 0x04;
            assert!(!c.handle_datagram(&bad, now).unwrap(), "{w:?} byte {i}");
            assert_eq!(c.poll_transmit(now).unwrap(), None, "{w:?} byte {i}");
        }
        assert_eq!(c.drops().unauthenticated, 6, "{w:?}");
        assert_eq!(c.drops().replayed, 0, "{w:?}");

        assert!(c.handle_datagram(&genuine, now).unwrap(), "{w:?}");
        let ack = c
            .poll_transmit(now)
            .unwrap()
            .expect("the push is acknowledged");
        let before = wrap_of(&s).received_ids.len();
        s.handle(&ack).unwrap();
        assert_eq!(wrap_of(&s).received_ids.len(), before + 1, "{w:?}");

        assert!(!c.handle_datagram(&genuine, now).unwrap());
        assert_eq!(c.drops().replayed, 1, "{w:?}");
        assert_eq!(c.poll_transmit(now).unwrap(), None, "{w:?}");
        assert!(c.is_established());
    }
}

/// A server with the key directions reversed, another digest, or another mode: every
/// packet fails authentication on both sides, so the handshake times out (retryable)
/// rather than failing with a terminal error.
#[test]
fn mismatched_wrapping_times_out_the_handshake() {
    let key = key_bytes(7);
    let cases = [
        (
            Wrapping::Crypt,
            server_wrap(Wrapping::Crypt, &key).reversed(),
        ),
        (
            Wrapping::Auth(TlsAuthDigest::Sha1),
            server_wrap(Wrapping::Auth(TlsAuthDigest::Sha1), &key).reversed(),
        ),
        (
            Wrapping::Auth(TlsAuthDigest::Sha1),
            server_wrap(Wrapping::Auth(TlsAuthDigest::Sha256), &key),
        ),
        (
            Wrapping::Crypt,
            server_wrap(Wrapping::Auth(TlsAuthDigest::Sha256), &key),
        ),
    ];
    for (i, (w, server)) in cases.into_iter().enumerate() {
        let (mut c, mut s) = pair(w);
        s.wrap = Some(server);
        let err = run_handshake(&mut c, &mut s, 0, 20).err().unwrap();
        assert!(matches!(err, VpnError::Timeout { .. }), "case {i}: {err:?}");
        assert!(wrap_of(&s).rejected > 0, "case {i}");
        assert!(wrap_of(&s).received_ids.is_empty(), "case {i}");
        assert!(!c.is_established());
    }
}

/// Wrapped datagrams are no larger than unwrapped ones: every key slot, the
/// renegotiated ones included, takes the wrapping overhead from its TLS payload.
#[test]
fn wrapping_overhead_comes_out_of_the_control_payload() {
    for (w, overhead) in [
        (Wrapping::Crypt, 40),
        (Wrapping::Auth(TlsAuthDigest::Sha1), 28),
        (Wrapping::Auth(TlsAuthDigest::Sha512), 72),
    ] {
        let (mut c, mut s, t0) = established_pair(w);
        s.start_renegotiation();
        exchange(&mut c, &mut s, t0).unwrap();
        assert_eq!(c.auth.overhead(), overhead);
        let slots: Vec<usize> = c.slots().map(|slot| slot.max_payload).collect();
        assert_eq!(slots, [MAX_CONTROL_PAYLOAD - overhead; 2], "{w:?}");
    }
    let c = client(&Pki::new());
    assert_eq!(c.current.max_payload, MAX_CONTROL_PAYLOAD);
}

/// Another server session under the same static key (a replayed reset answered by the
/// real server, or any holder of the key), stamping the latest possible time.
fn later_session(w: Wrapping) -> ServerWrap {
    let mut other = server_wrap(w, &key_bytes(7));
    other.time = u32::MAX;
    other
}

/// An authentic packet of another server session, with a later time, is dropped
/// without touching the replay window: the next genuine packet is still accepted, and
/// a replay of that one is still refused.
#[test]
fn authentic_packets_of_another_session_leave_the_replay_window_alone() {
    for w in ALL {
        let (mut c, mut s, now) = established_pair(w);
        while c.poll_transmit(now).unwrap().is_some() {}
        let mut other = later_session(w);
        for forged in [
            raw(CONTROL_V1, [0x11; 8], &[], None, Some(1)),
            raw(HARD_RESET_SERVER_V2, [0x11; 8], &[], None, Some(0)),
            soft_reset([0x11; 8], 1, 0),
        ] {
            assert!(!c.handle_datagram(&other.wrap(&forged), now).unwrap());
        }
        // The pinned session, on a key id it does not have (not a soft reset).
        let unknown_key = {
            let mut p = raw(CONTROL_V1, s.sid, &[], None, Some(0));
            p[0] |= 5;
            p
        };
        assert!(!c.handle_datagram(&other.wrap(&unknown_key), now).unwrap());
        let d = c.drops();
        assert_eq!((d.foreign_session, d.unknown_key), (3, 1), "{w:?}");
        assert_eq!((d.unauthenticated, d.replayed), (0, 0), "{w:?}");

        s.send_text(PUSH_REPLY);
        let genuine = s.poll_transmit(now).unwrap();
        assert!(c.handle_datagram(&genuine, now).unwrap(), "{w:?}");
        assert_eq!(c.drops().replayed, 0, "{w:?}");
        assert!(!c.handle_datagram(&genuine, now).unwrap());
        assert_eq!(c.drops().replayed, 1, "{w:?}");
        assert!(c.is_established());
    }
}

/// Before the server session is pinned: an authentic reset of another session that
/// acknowledges a session other than ours, or is not a valid first reset, pins nothing
/// and leaves the window alone, so the real server's handshake still completes.
#[test]
fn authentic_packets_before_the_pin_leave_the_replay_window_alone() {
    for w in ALL {
        let (mut c, mut s) = pair(w);
        let now = Instant::now();
        let hello = c.poll_transmit(now).unwrap().unwrap();
        let local: SessionId = hello[1..9].try_into().unwrap();
        let mut other = later_session(w);
        for forged in [
            raw(
                HARD_RESET_SERVER_V2,
                [0x11; 8],
                &[0],
                Some([0x77; 8]),
                Some(0),
            ),
            raw(HARD_RESET_SERVER_V2, [0x11; 8], &[0], Some(local), Some(3)),
            raw(CONTROL_V1, [0x11; 8], &[0], Some(local), Some(1)),
        ] {
            assert!(!c.handle_datagram(&other.wrap(&forged), now).unwrap());
        }
        assert_eq!(c.drops().foreign_session, 3, "{w:?}");
        s.handle(&hello).unwrap();
        run_handshake(&mut c, &mut s, 0, 100).unwrap();
        assert!(c.is_established(), "{w:?}");
        no_auth_drops(&c);
    }
}
