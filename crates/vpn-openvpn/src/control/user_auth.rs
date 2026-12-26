//! Username and password of key method 2, and the server's `auth-token` (openvpn 2.6
//! `ssl.c` `key_method_2_write`).
//!
//! Every key method 2 exchange, the first and each renegotiation, sends the username
//! and the password, or the token once the server pushed one. The first token replaces
//! the password, which is zeroized then: renegotiations need only the token. Each later
//! push replaces the token. The credentials belong to one control channel, so a token
//! never outlives the connect attempt, and the remote, that issued it.

use std::fmt;

use zeroize::Zeroizing;

use super::write_string;
use crate::push::AuthTokenPush;

/// Credentials of one session; never printed.
pub(crate) struct Credentials {
    username: String,
    /// The password, until the first token arrives.
    password: Option<Zeroizing<String>>,
    /// The latest `auth-token`.
    token: Option<Zeroizing<String>>,
    /// The latest `auth-token-user`: the username sent with the token.
    token_user: Option<Zeroizing<String>>,
}

impl Credentials {
    /// Credentials from a validated username and password.
    pub(crate) fn new(username: String, password: Zeroizing<String>) -> Self {
        Self {
            username,
            password: Some(password),
            token: None,
            token_user: None,
        }
    }

    /// Writes the username and password strings of key method 2: each a big-endian u16
    /// length that counts a trailing NUL, the bytes and the NUL. With a token, the
    /// password string carries the token, and the username `auth-token-user` when the
    /// server pushed one. Returns true when the token was written.
    pub(super) fn write(&self, out: &mut Vec<u8>) -> bool {
        let (user, password) = self.strings();
        write_string(out, user);
        write_string(out, password);
        self.token.is_some()
    }

    /// Bytes [`Self::write`] adds, without the length prefixes and NULs.
    pub(super) fn text_len(&self) -> usize {
        let (user, password) = self.strings();
        user.len() + password.len()
    }

    /// The username and password strings of the next key method 2 message.
    fn strings(&self) -> (&str, &str) {
        match &self.token {
            Some(token) => (self.token_user.as_deref().unwrap_or(&self.username), token),
            // `password` is `None` only once a token exists.
            None => (
                &self.username,
                self.password.as_deref().map_or("", String::as_str),
            ),
        }
    }

    /// Takes the token options of a push. The first token drops the password.
    pub(super) fn apply(&mut self, push: AuthTokenPush) {
        if let Some(user) = push.user {
            self.token_user = Some(user.0);
        }
        if let Some(token) = push.token {
            self.token = Some(token.0);
            self.password = None;
        }
    }

    /// True once the server pushed a token.
    #[cfg(test)]
    pub(crate) fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// The latest token.
    #[cfg(test)]
    pub(crate) fn token(&self) -> Option<&str> {
        self.token.as_deref().map(String::as_str)
    }

    /// True while the password is held.
    #[cfg(test)]
    pub(crate) fn has_password(&self) -> bool {
        self.password.is_some()
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::PushedSecret;

    fn secret(s: &str) -> Option<PushedSecret> {
        Some(PushedSecret(Zeroizing::new(s.to_owned())))
    }

    /// The bytes openvpn 2.6 `write_string` produces (`ssl.c:1980-1996`): u16 length
    /// including the NUL, the bytes, the NUL.
    #[test]
    fn username_and_password_are_length_prefixed_and_nul_terminated() {
        let c = Credentials::new("vpnrs".into(), Zeroizing::new("pw".into()));
        let mut out = Vec::new();
        assert!(!c.write(&mut out));
        assert_eq!(out, b"\x00\x06vpnrs\x00\x00\x03pw\x00");

        let c = Credentials::new("u".into(), Zeroizing::new(String::new()));
        let mut out = Vec::new();
        c.write(&mut out);
        assert_eq!(out, b"\x00\x02u\x00\x00\x01\x00");
    }

    #[test]
    fn the_first_token_replaces_and_drops_the_password() {
        let mut c = Credentials::new("vpnrs".into(), Zeroizing::new("pw".into()));
        c.apply(AuthTokenPush::default());
        assert!(c.has_password() && !c.has_token());
        c.apply(AuthTokenPush {
            token: secret("T1"),
            user: None,
        });
        assert!(!c.has_password() && c.has_token());
        let mut out = Vec::new();
        assert!(c.write(&mut out));
        assert_eq!(out, b"\x00\x06vpnrs\x00\x00\x03T1\x00");

        c.apply(AuthTokenPush {
            token: secret("T2"),
            user: secret("tok-user"),
        });
        let mut out = Vec::new();
        assert!(c.write(&mut out));
        assert_eq!(out, b"\x00\x09tok-user\x00\x00\x03T2\x00");
    }

    #[test]
    fn debug_never_shows_secrets() {
        let mut c = Credentials::new("vpnrs".into(), Zeroizing::new("hunter2".into()));
        assert!(!format!("{c:?}").contains("hunter2"));
        c.apply(AuthTokenPush {
            token: secret("SESS_ID_AT_x"),
            user: None,
        });
        let shown = format!("{c:?}");
        assert!(
            shown.contains("vpnrs") && !shown.contains("SESS_ID_AT_x"),
            "{shown}"
        );
    }
}
