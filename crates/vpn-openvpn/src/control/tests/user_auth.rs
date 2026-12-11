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
    let (m, sent_token) = key_method_2(Some(&creds)).unwrap();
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
fn refused_credentials_on_renegotiation_lose_the_tunnel() {
    let (mut c, mut s, t0) = established_with_auth(|_| {});
    s.auth.as_mut().unwrap().password = "changed".into();
    s.start_renegotiation();
    let err = exchange(&mut c, &mut s, t0).unwrap_err();
    assert!(
        matches!(&err, VpnError::TunnelLost(m) if m == "credentials rejected on renegotiation"),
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
