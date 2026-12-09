//! A minimal HTTP/1.1 client for the gateway portal.
//!
//! Requests carry a fixed set of headers. Responses are bounded to [`MAX_RESPONSE`]
//! bytes of headers plus body, framed by `Content-Length`, chunked encoding or the end
//! of the connection. Only the `SVPNCOOKIE` cookie is tracked. GET redirects are
//! followed only to the same origin, at most [`MAX_REDIRECTS`] times. Every request
//! uses a new connection.

use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use vpn_core::VpnError;
use zeroize::Zeroizing;

use crate::config::is_cookie_value;
use crate::form::Form;
use crate::tls::{Endpoint, Tls};

/// Largest response accepted: headers plus body.
pub(crate) const MAX_RESPONSE: usize = 64 * 1024;
/// Most redirects followed for one request.
pub(crate) const MAX_REDIRECTS: usize = 5;
/// The agent string both reference clients send.
pub(crate) const USER_AGENT: &str = "Mozilla/5.0 SV1";
/// Name of the session cookie.
pub(crate) const COOKIE_NAME: &str = "SVPNCOOKIE";
/// Most response headers parsed.
const MAX_HEADERS: usize = 64;

/// A parsed response. `Debug` never prints the cookie.
#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) status: u16,
    /// `Location` header, if any.
    pub(crate) location: Option<String>,
    /// A non-empty `SVPNCOOKIE` set by this response (or by a redirect before it).
    pub(crate) cookie: Option<SecretString>,
    pub(crate) body: Vec<u8>,
}

/// Why a response could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParseError {
    /// More than [`MAX_RESPONSE`] bytes.
    TooLarge,
    /// The connection ended before the response did.
    Truncated,
    /// Not a valid HTTP/1.x response.
    Malformed(&'static str),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::TooLarge => write!(f, "response larger than {MAX_RESPONSE} bytes"),
            ParseError::Truncated => f.write_str("response truncated"),
            ParseError::Malformed(why) => write!(f, "malformed response: {why}"),
        }
    }
}

impl From<ParseError> for VpnError {
    fn from(e: ParseError) -> Self {
        VpnError::Handshake(format!("gateway http: {e}"))
    }
}

/// How the body of a response ends.
enum Framing {
    None,
    Length(usize),
    Chunked,
    UntilClose,
}

/// Parses one response from `buf`. `eof` says that no more bytes will come. Returns
/// `Ok(None)` when more bytes are needed, or the response and the bytes it used.
pub(crate) fn parse_response(
    buf: &[u8],
    eof: bool,
) -> Result<Option<(Response, usize)>, ParseError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Response::new(&mut headers);
    let head_len = match parsed.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return if buf.len() > MAX_RESPONSE {
                Err(ParseError::TooLarge)
            } else if eof {
                Err(ParseError::Truncated)
            } else {
                Ok(None)
            };
        }
        Err(httparse::Error::TooManyHeaders) => {
            return Err(ParseError::Malformed("too many headers"));
        }
        Err(_) => return Err(ParseError::Malformed("bad status line or header")),
    };
    if head_len > MAX_RESPONSE {
        return Err(ParseError::TooLarge);
    }
    let status = parsed.code.ok_or(ParseError::Malformed("no status"))?;
    let mut location = None;
    let mut cookie = None;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for h in parsed.headers.iter() {
        let name = h.name;
        if name.eq_ignore_ascii_case("content-length") {
            let v = std::str::from_utf8(h.value)
                .ok()
                .map(str::trim)
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or(ParseError::Malformed("bad content-length"))?;
            if length.is_some_and(|l| l != v) {
                return Err(ParseError::Malformed("conflicting content-length"));
            }
            length = Some(v);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            let v = String::from_utf8_lossy(h.value).to_ascii_lowercase();
            if v.split(',').any(|t| t.trim() == "chunked") {
                chunked = true;
            } else if !v.trim().is_empty() && v.trim() != "identity" {
                return Err(ParseError::Malformed("unsupported transfer-encoding"));
            }
        } else if name.eq_ignore_ascii_case("location") {
            if location.is_some() {
                return Err(ParseError::Malformed("several locations"));
            }
            location = Some(
                std::str::from_utf8(h.value)
                    .map_err(|_| ParseError::Malformed("location is not text"))?
                    .trim()
                    .to_owned(),
            );
        } else if name.eq_ignore_ascii_case("set-cookie")
            && let Some(v) = session_cookie(h.value)
        {
            cookie = Some(v);
        }
    }
    let framing = if (100..200).contains(&status) || status == 204 || status == 304 {
        Framing::None
    } else if chunked {
        Framing::Chunked
    } else if let Some(l) = length {
        Framing::Length(l)
    } else {
        Framing::UntilClose
    };
    let rest = &buf[head_len..];
    let (body, used) = match framing {
        Framing::None => (Vec::new(), 0),
        Framing::Length(l) => {
            if head_len.saturating_add(l) > MAX_RESPONSE {
                return Err(ParseError::TooLarge);
            }
            if rest.len() < l {
                return if eof {
                    Err(ParseError::Truncated)
                } else {
                    Ok(None)
                };
            }
            (rest[..l].to_vec(), l)
        }
        Framing::Chunked => match decode_chunked(rest)? {
            Some(r) => r,
            None if buf.len() > MAX_RESPONSE => return Err(ParseError::TooLarge),
            None if eof => return Err(ParseError::Truncated),
            None => return Ok(None),
        },
        Framing::UntilClose => {
            if buf.len() > MAX_RESPONSE {
                return Err(ParseError::TooLarge);
            }
            if !eof {
                return Ok(None);
            }
            (rest.to_vec(), rest.len())
        }
    };
    Ok(Some((
        Response {
            status,
            location,
            cookie,
            body,
        },
        head_len + used,
    )))
}

/// Decodes a complete chunked body; `None` when more bytes are needed.
fn decode_chunked(mut rest: &[u8]) -> Result<Option<(Vec<u8>, usize)>, ParseError> {
    let total = rest.len();
    let mut body = Vec::new();
    loop {
        let Some(line_end) = find_crlf(rest) else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| ParseError::Malformed("chunk size is not text"))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        if size_text.is_empty() || size_text.len() > 8 {
            return Err(ParseError::Malformed("bad chunk size"));
        }
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| ParseError::Malformed("bad chunk size"))?;
        if size > MAX_RESPONSE || body.len() + size > MAX_RESPONSE {
            return Err(ParseError::TooLarge);
        }
        rest = &rest[line_end + 2..];
        if size == 0 {
            // Trailers, then an empty line.
            loop {
                let Some(end) = find_crlf(rest) else {
                    return Ok(None);
                };
                rest = &rest[end + 2..];
                if end == 0 {
                    return Ok(Some((body, total - rest.len())));
                }
            }
        }
        if rest.len() < size + 2 {
            return Ok(None);
        }
        if &rest[size..size + 2] != b"\r\n" {
            return Err(ParseError::Malformed("chunk not followed by CRLF"));
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn find_crlf(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}

/// The value of `SVPNCOOKIE` in a `Set-Cookie` header, if set to a valid non-empty
/// value. Any other cookie, and a cleared one, is ignored.
fn session_cookie(header: &[u8]) -> Option<SecretString> {
    let pair = header.split(|&b| b == b';').next()?;
    let eq = pair.iter().position(|&b| b == b'=')?;
    let name = pair[..eq].trim_ascii();
    if name != COOKIE_NAME.as_bytes() {
        return None;
    }
    let mut value = pair[eq + 1..].trim_ascii();
    if value.len() >= 2 && value[0] == b'"' && value[value.len() - 1] == b'"' {
        value = &value[1..value.len() - 1];
    }
    if !is_cookie_value(value) {
        return None;
    }
    std::str::from_utf8(value)
        .ok()
        .map(|v| SecretString::from(v.to_owned()))
}

/// Writes a request with the fixed header set. The buffer is zeroized on drop because
/// it may hold the cookie or a password.
pub(crate) fn request(
    method: &str,
    target: &str,
    authority: &str,
    cookie: Option<&SecretString>,
    form: Option<&Form>,
    close: bool,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(256));
    let mut line = |s: &str| {
        out.extend_from_slice(s.as_bytes());
        out.extend_from_slice(b"\r\n");
    };
    line(&format!("{method} {target} HTTP/1.1"));
    line(&format!("Host: {authority}"));
    line(&format!("User-Agent: {USER_AGENT}"));
    line("Accept: */*");
    if close {
        line("Connection: close");
    }
    if let Some(form) = form {
        line("Content-Type: application/x-www-form-urlencoded");
        line(&format!("Content-Length: {}", form.as_bytes().len()));
    }
    if let Some(c) = cookie {
        out.extend_from_slice(b"Cookie: ");
        out.extend_from_slice(COOKIE_NAME.as_bytes());
        out.push(b'=');
        out.extend_from_slice(c.expose_secret().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if let Some(form) = form {
        out.extend_from_slice(form.as_bytes());
    }
    out
}

/// Reads one response from `io`, keeping any bytes that follow it in `buf`.
pub(crate) async fn read_response<R: AsyncRead + Unpin>(
    io: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Response, VpnError> {
    let mut chunk = [0u8; 4096];
    let mut eof = false;
    loop {
        if let Some((response, used)) = parse_response(buf, eof)? {
            buf.drain(..used);
            return Ok(response);
        }
        let n = io.read(&mut chunk).await?;
        eof = n == 0;
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Sends one request on a new connection and reads the response.
async fn exchange(endpoint: &Endpoint, req: &[u8]) -> Result<Response, VpnError> {
    send(endpoint.connect().await?, req).await
}

/// Sends one request on `tls`, which the caller opened, and reads the response.
async fn send(mut tls: Tls, req: &[u8]) -> Result<Response, VpnError> {
    tls.write_all(req).await?;
    tls.flush().await?;
    let mut buf = Vec::new();
    let response = read_response(&mut tls, &mut buf).await;
    // Best effort: the response is complete either way.
    let _ = tls.shutdown().await;
    response
}

/// `GET target`, following same-origin redirects. A cookie set by a redirect is sent
/// on the next hop and reported on the final response.
pub(crate) async fn get(
    endpoint: &Endpoint,
    target: &str,
    cookie: Option<&SecretString>,
) -> Result<Response, VpnError> {
    // The target may carry a one-time SAML id.
    let mut target = Zeroizing::new(target.to_owned());
    let mut current = cookie.map(|c| SecretString::from(c.expose_secret().to_owned()));
    let mut set_by_redirect: Option<SecretString> = None;
    for _ in 0..=MAX_REDIRECTS {
        let req = request(
            "GET",
            &target,
            &endpoint.authority,
            current.as_ref(),
            None,
            true,
        );
        let mut response = exchange(endpoint, &req).await?;
        if let Some(c) = response.cookie.take() {
            current = Some(SecretString::from(c.expose_secret().to_owned()));
            set_by_redirect = Some(c);
        }
        let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
        match (redirect, response.location.as_deref()) {
            (true, Some(location)) => {
                *target = same_origin_target(location, endpoint).ok_or_else(|| {
                    VpnError::Handshake("gateway redirected to another origin".into())
                })?;
            }
            _ => {
                response.cookie = set_by_redirect;
                return Ok(response);
            }
        }
    }
    Err(VpnError::Handshake(format!(
        "gateway redirected more than {MAX_REDIRECTS} times"
    )))
}

/// `GET target` without following redirects.
pub(crate) async fn get_once(
    endpoint: &Endpoint,
    target: &str,
    cookie: Option<&SecretString>,
) -> Result<Response, VpnError> {
    let req = request("GET", target, &endpoint.authority, cookie, None, true);
    exchange(endpoint, &req).await
}

/// `POST target` with a form body. Redirects are returned, not followed.
pub(crate) async fn post_form(
    endpoint: &Endpoint,
    target: &str,
    form: &Form,
) -> Result<Response, VpnError> {
    let req = request("POST", target, &endpoint.authority, None, Some(form), true);
    exchange(endpoint, &req).await
}

/// `POST target` with `form` on a connection the caller already opened, so a failure
/// to reach the gateway is told apart from one after the form was sent.
pub(crate) async fn post_form_on(
    tls: Tls,
    endpoint: &Endpoint,
    target: &str,
    form: &Form,
) -> Result<Response, VpnError> {
    let req = request("POST", target, &endpoint.authority, None, Some(form), true);
    send(tls, &req).await
}

/// The request target of a redirect that stays on the gateway's origin: a path, or an
/// `https` URL whose authority is the gateway's. `None` for anything else.
pub(crate) fn same_origin_target(location: &str, endpoint: &Endpoint) -> Option<String> {
    if location.is_empty() || !location.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    if location.starts_with('/') {
        return (!location.starts_with("//")).then(|| location.to_owned());
    }
    let scheme = location.get(..8)?;
    if !scheme.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = &location[8..];
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let same = authority.eq_ignore_ascii_case(&endpoint.authority)
        || (endpoint.port == 443
            && authority
                .strip_suffix(":443")
                .is_some_and(|a| a.eq_ignore_ascii_case(&endpoint.authority)));
    if !same {
        return None;
    }
    Some(match path {
        "" => "/".to_owned(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_owned(),
    })
}

#[cfg(test)]
mod tests;
