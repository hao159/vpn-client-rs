//! Portal login: password, token challenges, SAML and an injected cookie.
//!
//! Error classification, the same for every path:
//! - a refusal by the gateway (HTTP 405, a refused code, an expired push) is
//!   [`VpnError::Rejected`];
//! - a network fault or a timeout is retryable, unless a one-time step (an OTP, a push
//!   or a browser login) was already used: then every failure is `Rejected`, so the
//!   session never asks for a second code or push. A failure to reach the gateway
//!   before the login form is sent is retryable even with an appended code, since the
//!   code never left the client;
//! - a push the gateway announces extends the connect deadline by
//!   [`FortiSslConfig::push_wait`];
//! - a dismissed prompt is [`VpnError::Cancelled`].

use std::future::Future;

use secrecy::{ExposeSecret, SecretString};
use vpn_core::{ConnectDeadline, EngineContext, OtpMode, PromptRequest, SessionEvent, VpnError};
use zeroize::Zeroizing;

use crate::config::{Auth, FortiSslConfig};
use crate::form::{Form, Input, parse_inputs, parse_pairs};
use crate::http::{self, Response};
use crate::tls::Endpoint;
use crate::xml::TunnelXml;

/// Path of the login form handler.
pub(crate) const LOGINCHECK: &str = "/remote/logincheck";
/// Path of the tunnel configuration.
pub(crate) const XML_PATH: &str = "/remote/fortisslvpn_xml";
/// Longest challenge text shown to the user.
const MAX_MESSAGE: usize = 200;
/// Values echoed from a token challenge, in order; `magic` goes last.
const ECHOED: [&str; 5] = ["reqid", "polid", "grp", "portal", "peer"];

/// An authenticated portal session of one connect attempt.
pub(crate) struct Login {
    pub(crate) cookie: SecretString,
    /// The caller supplied the cookie; it is never logged out.
    pub(crate) injected: bool,
    /// An OTP, a push or a browser login was used.
    pub(crate) one_time_used: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("cookie", &"<redacted>")
            .field("injected", &self.injected)
            .field("one_time_used", &self.one_time_used)
            .finish()
    }
}

/// Runs `fut` until `deadline`, which is read on every wake, so a pause moves it.
pub(crate) async fn bounded<T>(
    deadline: &ConnectDeadline,
    operation: &'static str,
    fut: impl Future<Output = Result<T, VpnError>>,
) -> Result<T, VpnError> {
    tokio::select! {
        r = fut => r,
        _ = deadline.sleep_until() => Err(VpnError::Timeout { operation, after: deadline.timeout() }),
    }
}

/// After a one-time step was used, any failure but a cancellation is a refusal.
pub(crate) fn after_one_time(e: VpnError) -> VpnError {
    match e {
        VpnError::Cancelled | VpnError::Rejected(_) => e,
        other => VpnError::Rejected(format!("{other}; not retried after a one-time login step")),
    }
}

/// What the login needs from the engine.
pub(crate) struct Portal<'a> {
    pub(crate) endpoint: &'a Endpoint,
    pub(crate) config: &'a FortiSslConfig,
    pub(crate) ctx: &'a EngineContext,
    /// The connect deadline, less the engine's margin.
    pub(crate) deadline: ConnectDeadline,
}

impl Portal<'_> {
    /// Logs in as configured.
    pub(crate) async fn login(&self) -> Result<Login, VpnError> {
        match &self.config.auth {
            Auth::Password {
                username,
                password,
                otp,
            } => self.password(username, password, *otp).await,
            Auth::Saml {
                callback_port,
                paste,
            } => crate::saml::login(self, *callback_port, *paste).await,
            Auth::Cookie(cookie) => Ok(Login {
                cookie: SecretString::from(cookie.expose_secret().to_owned()),
                injected: true,
                one_time_used: false,
            }),
        }
    }

    /// Fetches and parses the tunnel configuration of `login`'s session. A refused
    /// cookie is `Rejected` when the caller injected it (it has expired) or a one-time
    /// step was used; a fresh cookie refused once may be retried. Other failures are
    /// final only after a one-time step: a network fault with an injected cookie is
    /// retried with the same cookie.
    pub(crate) async fn tunnel_xml(
        &self,
        login: &Login,
        managed: bool,
    ) -> Result<TunnelXml, VpnError> {
        let classify = |e: VpnError| {
            if login.one_time_used {
                after_one_time(e)
            } else {
                e
            }
        };
        let refused = |e: VpnError| {
            if login.one_time_used || login.injected {
                after_one_time(e)
            } else {
                e
            }
        };
        let response = bounded(
            &self.deadline,
            "tunnel configuration",
            http::get_once(self.endpoint, XML_PATH, Some(&login.cookie)),
        )
        .await
        .map_err(classify)?;
        match response.status {
            200 => crate::xml::parse(&response.body).map_err(|e| {
                if managed {
                    VpnError::Rejected(
                        "gateway returned an unsupported tunnel configuration".into(),
                    )
                } else {
                    classify(VpnError::from(e))
                }
            }),
            301..=303 | 307 | 308 | 401 | 403 => Err(refused(VpnError::Handshake(
                "the gateway refused the session cookie (expired?)".into(),
            ))),
            status if managed => Err(VpnError::Rejected(format!(
                "the gateway refused the managed tunnel configuration: HTTP {status}"
            ))),
            status => Err(classify(VpnError::Handshake(format!(
                "tunnel configuration: HTTP {status}"
            )))),
        }
    }

    fn realm(&self) -> &str {
        self.config.realm.as_deref().unwrap_or("")
    }

    async fn post(&self, operation: &'static str, form: &Form) -> Result<Response, VpnError> {
        bounded(
            &self.deadline,
            operation,
            http::post_form(self.endpoint, LOGINCHECK, form),
        )
        .await
    }

    async fn password(
        &self,
        username: &str,
        password: &SecretString,
        otp: OtpMode,
    ) -> Result<Login, VpnError> {
        let mut credential = Zeroizing::new(password.expose_secret().to_owned());
        let mut one_time_used = false;
        if otp == OtpMode::Append {
            let code = self
                .ctx
                .prompt(PromptRequest::Otp {
                    message: "Enter the one-time code".into(),
                })
                .await?;
            credential.push_str(code.expose_secret());
            one_time_used = true;
        }
        let mut form = Form::default();
        form.push("ajax", "1")
            .push("username", username)
            .push("realm", self.realm())
            .push("credential", &credential)
            .push("just_logged_in", "1");
        drop(credential);
        // A failure to reach the gateway leaves the code unsent, so the attempt stays
        // retryable (the next one asks for a fresh code). Once the form is on its way,
        // a failure after a code is final.
        let tls = bounded(&self.deadline, "login", self.endpoint.connect()).await?;
        let fail = |e: VpnError| if one_time_used { after_one_time(e) } else { e };
        let response = bounded(
            &self.deadline,
            "login",
            http::post_form_on(tls, self.endpoint, LOGINCHECK, &form),
        )
        .await
        .map_err(fail)?;
        let login = |cookie| Login {
            cookie,
            injected: false,
            one_time_used,
        };
        match first_step(response) {
            Step::Done(cookie) => Ok(login(cookie)),
            Step::Token(pairs) => self.token(username, &pairs).await.map(|cookie| Login {
                cookie,
                injected: false,
                one_time_used: true,
            }),
            Step::HtmlForm(inputs) => self.html_form(&inputs).await.map(|cookie| Login {
                cookie,
                injected: false,
                one_time_used: true,
            }),
            Step::Refused(why) => Err(VpnError::Rejected(why.into())),
            Step::Unexpected(status) => Err(fail(VpnError::Handshake(format!(
                "unexpected login response: HTTP {status}"
            )))),
        }
    }

    /// Answers a `tokeninfo` challenge: a FortiToken push, or a prompted code.
    async fn token(
        &self,
        username: &str,
        pairs: &[(String, String)],
    ) -> Result<SecretString, VpnError> {
        let value = |name: &str| {
            pairs
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        let message =
            vpn_core::sanitize_text(value("chal_msg").unwrap_or("").as_bytes(), MAX_MESSAGE);
        let push = value("tokeninfo") == Some("ftm_push");
        let code = if push {
            let message = if message.is_empty() {
                "Approve the FortiToken push notification".to_owned()
            } else {
                message
            };
            let _ = self
                .ctx
                .events
                .try_send(SessionEvent::PushPending { message });
            None
        } else {
            let message = if message.is_empty() {
                "Enter the one-time code".to_owned()
            } else {
                message
            };
            Some(self.ctx.prompt(PromptRequest::Otp { message }).await?)
        };
        let mut form = Form::default();
        form.push("username", username)
            .push("code", code.as_ref().map_or("", |c| c.expose_secret()))
            .push("realm", self.realm());
        for name in ECHOED {
            if let Some(v) = value(name) {
                form.push(name, v);
            }
        }
        if push {
            form.push("ftmpush", "1");
        } else if let Some(magic) = value("magic") {
            form.push("magic", magic);
        }
        drop(code);
        // The gateway holds a push request until the user answers or the push expires.
        // The gateway announced the push, so the deadline grows by `push_wait`, once.
        if push {
            self.deadline.extend(self.config.push_wait);
        }
        let operation = if push {
            "push approval"
        } else {
            "one-time code"
        };
        // A timeout names the whole limit, the push wait included.
        let extended = |e: VpnError| match e {
            VpnError::Timeout { operation, after } if push => VpnError::Timeout {
                operation,
                after: after + self.config.push_wait,
            },
            other => other,
        };
        let response = self
            .post(operation, &form)
            .await
            .map_err(|e| after_one_time(extended(e)))?;
        response.cookie.ok_or_else(|| {
            VpnError::Rejected(if push {
                "the push was not approved".into()
            } else {
                "the gateway refused the one-time code".into()
            })
        })
    }

    /// Answers the HTML form 2FA: the form's fields posted back with `credential` set
    /// to the prompted code.
    async fn html_form(&self, inputs: &[Input]) -> Result<SecretString, VpnError> {
        let code = self
            .ctx
            .prompt(PromptRequest::Otp {
                message: "Enter the one-time code".into(),
            })
            .await?;
        let mut form = Form::default();
        let mut has_credential = false;
        for input in inputs {
            if matches!(input.kind.as_str(), "submit" | "button" | "reset" | "image") {
                continue;
            }
            if input.name == "credential" {
                has_credential = true;
                form.push("credential", code.expose_secret());
            } else {
                form.push(&input.name, &input.value);
            }
        }
        if !has_credential {
            form.push("credential", code.expose_secret());
        }
        drop(code);
        let response = self
            .post("one-time code", &form)
            .await
            .map_err(after_one_time)?;
        response
            .cookie
            .ok_or_else(|| VpnError::Rejected("the gateway refused the one-time code".into()))
    }
}

/// The gateway's answer to the password.
#[derive(Debug)]
pub(crate) enum Step {
    Done(SecretString),
    Token(Vec<(String, String)>),
    HtmlForm(Vec<Input>),
    Refused(&'static str),
    Unexpected(u16),
}

/// Classifies the response to the first `logincheck`.
pub(crate) fn first_step(response: Response) -> Step {
    if let Some(cookie) = response.cookie {
        return Step::Done(cookie);
    }
    match response.status {
        405 => Step::Refused("the gateway refused the username or password"),
        200 => {
            let pairs = parse_pairs(&response.body);
            if pairs.iter().any(|(n, _)| n == "tokeninfo") {
                Step::Token(pairs)
            } else {
                Step::Refused("the gateway refused the login")
            }
        }
        401 => {
            let inputs = parse_inputs(&response.body);
            if inputs.is_empty() {
                Step::Refused("the gateway refused the login")
            } else {
                Step::HtmlForm(inputs)
            }
        }
        other => Step::Unexpected(other),
    }
}

#[cfg(test)]
mod tests;
