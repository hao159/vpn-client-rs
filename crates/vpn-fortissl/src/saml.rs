//! SAML login through the system browser.
//!
//! The browser logs in at `/remote/saml/start`, and the gateway redirects it to
//! `http://127.0.0.1:<port>/?id=<id>`. The client trades the id for `SVPNCOOKIE` with
//! `GET /remote/saml/auth_id?id=<id>`.
//!
//! The callback listener binds IPv4 loopback only, before the browser is opened. Each
//! request must name `127.0.0.1:<port>` or `localhost:<port>` as `Host` (so a page
//! that rebinds a DNS name to loopback is refused), must be a top-level navigation when
//! the browser says (`Sec-Fetch-Dest: document`), and must carry a well-formed id.
//! Requests are bounded in size and time. The callback carries no `state` value that
//! binds it to this login. While the listener waits, a local process, or any web page
//! the user has open (by navigating the top-level window to the callback URL, which
//! passes the checks above), could plant an id of its own on the same gateway; the first
//! valid id wins and the client would join the attacker's session. On Windows another
//! process of the same user can also bind the port with `SO_REUSEADDR`. These residual
//! risks are documented, not solved here.

use std::net::Ipv4Addr;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use vpn_core::{PromptRequest, SessionEvent, VpnError};
use zeroize::Zeroizing;

use crate::form::encode_component;
use crate::http;
use crate::login::{Login, Portal, after_one_time, bounded};
use crate::tls::Endpoint;

/// Longest callback request head accepted.
pub(crate) const MAX_CALLBACK_REQUEST: usize = 8 * 1024;
/// Time a browser connection may take to send its request.
pub(crate) const CALLBACK_READ_TIME: Duration = Duration::from_secs(10);
/// Most callback connections served at once.
/// Pause after a failed accept.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const MAX_CONNECTIONS: usize = 16;
/// Longest SAML id accepted.
pub(crate) const MAX_ID_LEN: usize = 256;
/// Time to let the browser receive the success page before the listener closes.
const FAREWELL: Duration = Duration::from_secs(2);

const PAGE_OK: &str = "Login complete. You can close this window.";
const PAGE_FAILED: &str = "This login could not be used. Try again from the VPN client.";
const PAGE_BAD: &str = "Bad request.";
const PAGE_NOT_FOUND: &str = "Not found.";

/// True for 1 to 256 characters of `[A-Za-z0-9._~-]`.
pub(crate) fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

/// The login page the browser opens.
pub(crate) fn start_url(endpoint: &Endpoint, realm: Option<&str>) -> String {
    let mut url = format!(
        "https://{}/remote/saml/start?redirect=1",
        endpoint.authority
    );
    if let Some(realm) = realm {
        url.push_str("&realm=");
        encode_component(realm, &mut url);
    }
    url
}

/// Trades a SAML id for the session cookie; `None` when the gateway refuses it.
pub(crate) async fn auth_id(
    endpoint: &Endpoint,
    id: &SecretString,
) -> Result<Option<SecretString>, VpnError> {
    let target = Zeroizing::new(format!("/remote/saml/auth_id?id={}", id.expose_secret()));
    Ok(http::get(endpoint, &target, None).await?.cookie)
}

/// Logs in through the browser, or with a pasted id when `paste` is set.
pub(crate) async fn login(
    portal: &Portal<'_>,
    callback_port: u16,
    paste: bool,
) -> Result<Login, VpnError> {
    let url = start_url(portal.endpoint, portal.config.realm.as_deref());
    let cookie = if paste {
        open_browser(portal, url);
        let id = portal
            .ctx
            .prompt(PromptRequest::Secret {
                label: "SAML id".into(),
            })
            .await?;
        let id = SecretString::from(id.expose_secret().trim().to_owned());
        if !valid_id(id.expose_secret()) {
            return Err(VpnError::Rejected("the pasted SAML id is not valid".into()));
        }
        bounded(
            &portal.deadline,
            "saml login",
            auth_id(portal.endpoint, &id),
        )
        .await
        .map_err(after_one_time)?
        .ok_or_else(|| VpnError::Rejected("the gateway refused the SAML id".into()))?
    } else {
        // Bound before the browser opens, so the redirect cannot reach anyone else.
        // A busy port is a local condition: retryable.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, callback_port))
            .await
            .map_err(|e| {
                VpnError::Handshake(format!(
                    "saml callback listener on 127.0.0.1:{callback_port}: {e}"
                ))
            })?;
        open_browser(portal, url);
        let try_timeout = portal.deadline.timeout();
        portal
            .ctx
            .interactive(serve(listener, callback_port, portal.endpoint, try_timeout))
            .await??
    };
    Ok(Login {
        cookie,
        injected: false,
        one_time_used: true,
    })
}

fn open_browser(portal: &Portal<'_>, url: String) {
    if let Err(e) = portal
        .ctx
        .events
        .try_send(SessionEvent::OpenBrowser { url })
    {
        tracing::warn!(error = %e, "browser login event not delivered");
    }
}

/// A well-formed id from the browser, waiting for its verdict.
struct Callback {
    id: SecretString,
    verdict: oneshot::Sender<bool>,
}

/// Serves callbacks until one id yields a cookie. Ids are tried one at a time; each
/// try is bounded by `try_timeout`, and a failed one leaves the listener open.
async fn serve(
    listener: TcpListener,
    port: u16,
    endpoint: &Endpoint,
    try_timeout: Duration,
) -> Result<SecretString, VpnError> {
    let (tx, mut rx) = mpsc::channel::<Callback>(MAX_CONNECTIONS);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    if !peer.ip().is_loopback() || connections.len() >= MAX_CONNECTIONS {
                        continue;
                    }
                    connections.spawn(serve_connection(stream, port, tx.clone()));
                }
                // Persistent failures (out of file descriptors) must not spin.
                Err(e) => {
                    tracing::debug!(error = %e, "saml callback accept failed");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            },
            Some(callback) = rx.recv() => {
                let cookie = match tokio::time::timeout(try_timeout, auth_id(endpoint, &callback.id)).await {
                    Ok(Ok(Some(cookie))) => Some(cookie),
                    Ok(Ok(None)) => None,
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "saml id could not be checked");
                        None
                    }
                    Err(_) => None,
                };
                let accepted = cookie.is_some();
                let _ = callback.verdict.send(accepted);
                if let Some(cookie) = cookie {
                    // Let the browser receive the success page; other connections are
                    // aborted when the set drops.
                    let _ = tokio::time::timeout(FAREWELL, async {
                        while let Some(done) = connections.join_next().await {
                            if done.unwrap_or(false) {
                                break;
                            }
                        }
                    })
                    .await;
                    return Ok(cookie);
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// Reads one request, checks it, and answers with a fixed page. True when this
/// request's id was accepted.
async fn serve_connection(mut stream: TcpStream, port: u16, tx: mpsc::Sender<Callback>) -> bool {
    let head = match tokio::time::timeout(CALLBACK_READ_TIME, read_head(&mut stream)).await {
        Ok(Some(head)) => head,
        _ => return false,
    };
    let (status, page, accepted) = match check_callback(&head, port) {
        Ok(id) => {
            let (verdict, rx) = oneshot::channel();
            if tx.send(Callback { id, verdict }).await.is_err() {
                return false;
            }
            if rx.await.unwrap_or(false) {
                ("200 OK", PAGE_OK, true)
            } else {
                ("403 Forbidden", PAGE_FAILED, false)
            }
        }
        Err(Refusal::NotFound) => ("404 Not Found", PAGE_NOT_FOUND, false),
        Err(Refusal::Bad(why)) => {
            tracing::debug!(why, "saml callback refused");
            ("400 Bad Request", PAGE_BAD, false)
        }
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
    accepted
}

/// Reads a request head (up to the empty line); `None` when it is too large or the
/// connection ends first.
async fn read_head(stream: &mut TcpStream) -> Option<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(buf);
        }
        if buf.len() > MAX_CALLBACK_REQUEST {
            return None;
        }
    }
}

/// Why a callback request was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Another path, such as `/favicon.ico`.
    NotFound,
    /// Malformed, wrong `Host`, not a document navigation, or a bad id.
    Bad(&'static str),
}

/// Checks a callback request head and returns its id.
pub(crate) fn check_callback(head: &[u8], port: u16) -> Result<SecretString, Refusal> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(Refusal::Bad("malformed request")),
    }
    if req.method != Some("GET") {
        return Err(Refusal::Bad("not a GET"));
    }
    let mut host = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err(Refusal::Bad("several Host headers"));
            }
            host = Some(h.value);
        } else if h.name.eq_ignore_ascii_case("sec-fetch-dest")
            && !h.value.trim_ascii().eq_ignore_ascii_case(b"document")
        {
            return Err(Refusal::Bad("not a top-level navigation"));
        }
    }
    let host = host.ok_or(Refusal::Bad("no Host"))?.trim_ascii();
    let allowed = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    if !allowed
        .iter()
        .any(|a| host.eq_ignore_ascii_case(a.as_bytes()))
    {
        return Err(Refusal::Bad("wrong Host"));
    }
    let path = req.path.ok_or(Refusal::Bad("no path"))?;
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    if path != "/" {
        return Err(Refusal::NotFound);
    }
    let mut id = None;
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix("id=") {
            if id.is_some() {
                return Err(Refusal::Bad("several ids"));
            }
            id = Some(v);
        }
    }
    let id = id.ok_or(Refusal::Bad("no id"))?;
    if !valid_id(id) {
        return Err(Refusal::Bad("malformed id"));
    }
    Ok(SecretString::from(id.to_owned()))
}

#[cfg(test)]
mod tests;
