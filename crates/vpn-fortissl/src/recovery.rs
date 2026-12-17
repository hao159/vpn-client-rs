//! Explicit caller-owned cookie renewal. Raw previous tokens are not retained.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use ring::hmac;
use secrecy::{ExposeSecret, SecretString};
use vpn_core::{ConnectDeadline, VpnError};

use crate::config::is_cookie_value;
use crate::login::bounded;

const MAX_SESSION_COOKIES: usize = 64;
type CookieFuture = Pin<Box<dyn Future<Output = Option<SecretString>> + Send>>;
type Provider = dyn Fn() -> CookieFuture + Send + Sync;

struct History {
    initial: Option<SecretString>,
    used: Vec<hmac::Tag>,
}

pub(crate) struct Cookies {
    history: Mutex<History>,
    key: hmac::Key,
    fresh: Box<Provider>,
}

impl Cookies {
    pub(crate) fn new<F, Fut>(initial: SecretString, fresh: F) -> Result<Self, VpnError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<SecretString>> + Send + 'static,
    {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .map_err(|_| {
                VpnError::Engine("could not initialize the credential replay guard".into())
            })?;
        Ok(Self {
            history: Mutex::new(History {
                initial: Some(initial),
                used: Vec::new(),
            }),
            key,
            fresh: Box::new(move || Box::pin(fresh())),
        })
    }

    pub(crate) async fn next(&self, deadline: &ConnectDeadline) -> Result<SecretString, VpnError> {
        let initial = {
            let mut history = self
                .history
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if history.used.len() >= MAX_SESSION_COOKIES {
                return Err(VpnError::Rejected(
                    "FortiSSL session credential budget exhausted".into(),
                ));
            }
            history.initial.take()
        };
        let cookie = match initial {
            Some(cookie) => cookie,
            None => bounded(deadline, "fresh FortiSSL credentials", async {
                (self.fresh)().await.ok_or_else(|| {
                    VpnError::Rejected(
                        "the caller declined to supply fresh FortiSSL credentials".into(),
                    )
                })
            })
            .await
            .map_err(|e| match e {
                VpnError::Timeout { .. } => VpnError::Rejected(
                    "the caller did not supply fresh FortiSSL credentials before the deadline"
                        .into(),
                ),
                other => other,
            })?,
        };
        let raw = cookie.expose_secret().as_bytes();
        if !is_cookie_value(raw) {
            return Err(VpnError::Rejected("invalid fresh FortiSSL cookie".into()));
        }
        let tag = hmac::sign(&self.key, raw);
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if history.used.len() >= MAX_SESSION_COOKIES {
            return Err(VpnError::Rejected(
                "FortiSSL session credential budget exhausted".into(),
            ));
        }
        if history
            .used
            .iter()
            .any(|old| hmac::verify(&self.key, raw, old.as_ref()).is_ok())
        {
            return Err(VpnError::Rejected(
                "the FortiSSL cookie was already used by this session".into(),
            ));
        }
        history.used.push(tag);
        Ok(cookie)
    }
}
