//! Credentials and `auth-token` in the control channel: key method 2 encoding, token
//! renewal over renegotiations, `AUTH_FAILED` mapping and pushes after setup.

use super::*;
use crate::testing::ServerAuth;

/// Established client and server checking `alice`/`s3cret`, with `tune` applied to the
/// server's checks and no client renegotiation timer.
fn established_with_auth(
    tune: impl FnOnce(&mut ServerAuth),
) -> (ControlChannel, TestServer, Instant) {
    let pki = Pki::new();
    let mut c = client(&pki);
    c.set_rekey_timers(no_client_timer());
    c.set_credentials(Credentials::new(
        "alice".into(),
        Zeroizing::new("s3cret".into()),
    ));
    let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
    let mut auth = ServerAuth::new("alice", "s3cret");
    tune(&mut auth);
    s.auth = Some(auth);
    let now = run_handshake(&mut c, &mut s, 0, 100).unwrap();
    c.take_established().unwrap();
    (c, s, now)
}

fn seen(key_id: u8, secret: &str) -> (u8, String, String) {
    (key_id, "alice".into(), secret.into())
}

#[test]
fn credentials_go_in_key_method_2() {
    let creds = Credentials::new("alice".into(), Zeroizing::new("s3cret".into()));
    let (m, sent_token) = key_method_2(Some(&creds), &[0; 112], OCC_OPTIONS);
    assert!(!sent_token);
    let mut r = Reader(&m[5 + 112..]);
    let opts_len = usize::from(r.u16().unwrap());
    r.take(opts_len).unwrap();
    assert_eq!(r.u16().unwrap(), 6);
    assert_eq!(r.take(6).unwrap(), b"alice\0");
    assert_eq!(r.u16().unwrap(), 7);
    assert_eq!(r.take(7).unwrap(), b"s3cret\0");
    let pi_len = usize::from(r.u16().unwrap());
    r.take(pi_len).unwrap();
    assert!(r.0.is_empty());
}

#[test]
fn renegotiations_send_the_latest_auth_token_and_the_password_is_dropped() {
    let (mut c, mut s, t0) = established_with_auth(|a| a.gen_token = true);
    let creds = c.credentials().unwrap();
    assert!(creds.has_token() && !creds.has_password());
    for key_id in 1..=2 {
        assert_eq!(s.start_renegotiation(), key_id);
        exchange(&mut c, &mut s, t0).unwrap();
    }
    assert_eq!(
        s.credentials_seen,
        [
            seen(0, "s3cret"),
            seen(1, "SESS_ID_AT_1"),
            // The token the server pushed after the first renegotiation.
            seen(2, "SESS_ID_AT_2"),
        ]
    );
    assert_eq!(c.current_key_id(), 2);
    assert_eq!(c.drops().push_options_ignored, 0);
}

#[test]
fn a_refused_token_on_renegotiation_loses_the_tunnel() {
    let (mut c, mut s, t0) = established_with_auth(|a| a.gen_token = true);
    s.auth.as_mut().unwrap().reject_tokens = true;
    s.start_renegotiation();
    let err = exchange(&mut c, &mut s, t0).unwrap_err();
    assert!(
        matches!(&err, VpnError::TunnelLost(m) if m == "auth-token rejected"),
        "{err:?}"
    );
}

#[test]
fn refused_credentials_on_renegotiation_are_an_authentication_failure() {
    let (mut c, mut s, t0) = established_with_auth(|_| {});
    s.auth.as_mut().unwrap().password = "changed".into();
    s.start_renegotiation();
    let err = exchange(&mut c, &mut s, t0).unwrap_err();
    assert!(
        matches!(&err, VpnError::AuthenticationFailed(m) if m == "credentials rejected on renegotiation"),
        "{err:?}"
    );
    // Without a token, the renegotiation resent the password.
    assert_eq!(s.credentials_seen, [seen(0, "s3cret"), seen(1, "s3cret")]);
}

#[test]
fn a_push_after_setup_changes_only_the_token() {
    let (mut c, mut s, now) = established_with_auth(|_| {});
    assert!(!c.credentials().unwrap().has_token());
    s.send_text(
        "PUSH_REPLY,route 10.99.0.0 255.255.0.0,redirect-gateway def1,\
         auth-token SESS_ID_AT_pushed,peer-id 3",
    );
    assert!(deliver(&mut c, &mut s, now).unwrap());
    assert!(c.is_established());
    assert_eq!(c.drops().push_options_ignored, 2);
    assert!(c.credentials().unwrap().has_token());
    // A malformed one is ignored as a whole; the tunnel stays.
    s.send_text("PUSH_REPLY,auth-token");
    assert!(deliver(&mut c, &mut s, now).unwrap());
    assert!(c.is_established());
}

#[test]
fn a_pushed_token_without_credentials_is_dropped() {
    let (mut c, mut s, now) = established();
    s.send_text("PUSH_REPLY,auth-token SESS_ID_AT_x");
    assert!(deliver(&mut c, &mut s, now).unwrap());
    assert!(c.credentials().is_none());
}

#[test]
fn challenge_and_pending_authentication_are_refused_without_echo() {
    for reply in [
        "AUTH_FAILED,CRV1:R,E:c3RhdGU=:YWxpY2U=:Enter code",
        "AUTH_PENDING,timeout 60",
    ] {
        let pki = Pki::new();
        let mut c = client(&pki);
        let mut s = TestServer::new(pki.server_config(&[&TLS13], None));
        s.push_reply = reply.to_owned();
        let err = run_handshake(&mut c, &mut s, 0, 50).err().unwrap();
        assert!(
            matches!(&err, VpnError::Rejected(m) if m.contains("not supported")),
            "{reply}: {err:?}"
        );
        assert!(!err.to_string().contains("c3RhdGU"), "{err}");
    }
}

#[test]
fn a_client_without_a_certificate_completes_the_handshake() {
    let pki = Pki::new();
    let mut c = ControlChannel::new(
        pki.client_config_without_certificate(),
        "127.0.0.1".parse().unwrap(),
        ControlAuth::none(),
    )
    .unwrap();
    c.set_credentials(Credentials::new(
        "alice".into(),
        Zeroizing::new("s3cret".into()),
    ));
    let mut s = TestServer::new(pki.server_config_without_client_auth());
    s.auth = Some(ServerAuth::new("alice", "s3cret"));
    run_handshake(&mut c, &mut s, 0, 100).unwrap();
    assert_eq!(s.credentials_seen, [seen(0, "s3cret")]);
}

/// openvpn 2.6 sends the token refresh on its primary key, which is still the old one
/// while the client's renegotiation waits for the server's key method 2: the token is
/// taken from the old key, and the next renegotiation sends it.
#[test]
fn a_token_refresh_on_the_old_key_during_a_renegotiation_is_taken() {
    let (mut c, mut s, t0) = established_with_auth(|a| a.gen_token = true);
    s.token_on_old_key = true;
    s.start_renegotiation();
    let mut taken_while_pending = false;
    for _ in 0..200 {
        let mut idle = true;
        while let Some(d) = c.poll_transmit(t0).unwrap() {
            idle = false;
            s.handle(&d).unwrap();
        }
        while let Some(d) = s.poll_transmit(t0) {
            idle = false;
            c.handle_datagram(&d, t0).unwrap();
            let token = c.credentials().unwrap().token();
            if token == Some("SESS_ID_AT_2") && c.pending_key_id().is_some() {
                taken_while_pending = true;
            }
        }
        if idle {
            break;
        }
    }
    assert!(
        taken_while_pending,
        "the refresh arrived after the new key was ready"
    );
    assert_eq!(c.current_key_id(), 1);
    s.start_renegotiation();
    exchange(&mut c, &mut s, t0).unwrap();
    assert_eq!(s.credentials_seen.last(), Some(&seen(2, "SESS_ID_AT_2")));
}

/// Writes tracing output into a shared buffer.
#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn ignored_push_options_warn_once_per_session() {
    let (mut c, mut s, now) = established();
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        for _ in 0..3 {
            s.send_text(crate::testing::PUSH_REPLY);
            deliver(&mut c, &mut s, now).unwrap();
        }
    });
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        log.matches("ignoring options of a PUSH_REPLY").count(),
        1,
        "{log}"
    );
    assert_eq!(c.drops().push_options_ignored, 27);
}
