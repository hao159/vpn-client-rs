//! Ending the gateway session.
//!
//! A session cookie lives for one connect attempt. Once the login produced it, a
//! [`SessionGuard`] owns the logout: on any error or drop it spawns a best-effort
//! `GET /remote/logout` on a fresh TLS connection, capped at [`DETACHED_LOGOUT`] and
//! detached from the dropped future. Once the tunnel is established the guard moves to
//! the driver, which logs out inline on disconnect. A cookie the caller injected is
//! never logged out: the caller owns it. The gateway's idle timeout ends any session a
//! logout could not reach.

use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use vpn_core::VpnError;

use crate::http;
use crate::login::Login;
use crate::tls::Endpoint;

/// Path that ends the session.
pub(crate) const LOGOUT_PATH: &str = "/remote/logout";
/// Time limit of a detached logout.
pub(crate) const DETACHED_LOGOUT: Duration = Duration::from_secs(3);

/// Sends the logout request; the gateway's answer does not matter.
pub(crate) async fn logout(endpoint: &Endpoint, cookie: &SecretString) -> Result<(), VpnError> {
    http::get_once(endpoint, LOGOUT_PATH, Some(cookie)).await?;
    Ok(())
}

/// Logs a session out unless it was handed over or injected.
pub(crate) struct SessionGuard {
    endpoint: Endpoint,
    /// The cookie to log out; `None` for an injected cookie or after the logout.
    cookie: Option<SecretString>,
}

impl std::fmt::Debug for SessionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionGuard")
            .field("owned", &self.cookie.is_some())
            .finish_non_exhaustive()
    }
}

impl SessionGuard {
    pub(crate) fn new(endpoint: &Endpoint, login: &Login) -> Self {
        Self {
            endpoint: endpoint.clone(),
            cookie: (!login.injected)
                .then(|| SecretString::from(login.cookie.expose_secret().to_owned())),
        }
    }

    /// Logs out now, within `budget`. True when the gateway answered.
    ///
    /// The cookie stays in the guard until the gateway answered: a budget too small for
    /// the request, a failure, or this future being dropped mid-request leaves the
    /// logout to the guard's detached one.
    pub(crate) async fn logout_within(mut self, budget: Duration) -> bool {
        let Some(cookie) = self.cookie.as_ref() else {
            return true;
        };
        match tokio::time::timeout(budget, logout(&self.endpoint, cookie)).await {
            Ok(Ok(())) => {
                self.cookie = None;
                true
            }
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "logout failed; retrying detached");
                false
            }
            Err(_) => {
                tracing::debug!(?budget, "logout timed out; retrying detached");
                false
            }
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let Some(cookie) = self.cookie.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::debug!(
                "no runtime for the logout; the gateway's idle timeout ends the session"
            );
            return;
        };
        let endpoint = self.endpoint.clone();
        runtime.spawn(async move {
            match tokio::time::timeout(DETACHED_LOGOUT, logout(&endpoint, &cookie)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!(error = %e, "detached logout failed"),
                Err(_) => tracing::debug!("detached logout timed out"),
            }
        });
    }
}
