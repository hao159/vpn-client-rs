//! The fixture gateway: a TLS server on 127.0.0.1 with the portal endpoints.
//!
//! Every behaviour traces to the protocol notes:
//! - `POST /remote/logincheck`: `SVPNCOOKIE` on success, HTTP 405 for bad credentials,
//!   HTTP 200 with `ret=…,tokeninfo=…` for a token challenge (echoed `reqid`, `polid`,
//!   `grp`, `portal`, `peer`, then `magic` last; `ftmpush=1` and no `magic` for a push),
//!   HTTP 401 with an HTML form for the form-style 2FA;
//! - `GET /remote/saml/auth_id?id=…` trades a one-shot id for the cookie;
//! - `GET /remote/fortisslvpn_xml` returns the `<sslvpn-tunnel>` document;
//! - `GET /remote/logout` ends the session.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;

use crate::config::{Auth, FortiSslConfig, Gateway as GatewayAddr};

/// Name in the fixture's certificate; use it as `server_name`.
pub const SERVER_NAME: &str = "gw.example.test";
/// Address the fixture assigns to the client.
pub const ASSIGNED: Ipv4Addr = Ipv4Addr::new(10, 212, 134, 200);
/// An address inside the fixture's split-tunnel includes, used for the gateway side
/// of inner traffic.
pub const INNER_PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// DNS server in the default configuration.
pub const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);
/// DNS server outside every include in the default configuration.
pub const DNS_OUTSIDE: Ipv4Addr = Ipv4Addr::new(172, 16, 9, 9);

/// The default tunnel configuration, shaped like the example in the protocol notes.
pub const DEFAULT_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<sslvpn-tunnel ver="2" dtls="1">
  <dtls-config heartbeat-interval="10" heartbeat-fail-count="10"/>
  <tunnel-method value="ppp"/>
  <fos platform="FGVM64" major="7" minor="4" patch="3"/>
  <auth-ses tun-connect-without-reauth="0"/>
  <ipv4>
    <dns ip="10.0.0.53"/>
    <dns ip="172.16.9.9"/>
    <dns domain="example.internal"/>
    <split-dns domains="corp.example" dnsserver1="10.0.0.53"/>
    <assigned-addr ipv4="10.212.134.200"/>
    <split-tunnel-info>
      <addr ip="10.0.0.0" mask="255.255.0.0"/>
      <addr ip="192.168.0.0" mask="255.255.255.0" negate="1"/>
    </split-tunnel-info>
  </ipv4>
  <idle-timeout val="3600"/>
  <auth-timeout val="18000"/>
</sslvpn-tunnel>
"#;

/// Values the fixture sends in a token challenge. They contain characters a form body
/// must encode.
pub const CHALLENGE_GRP: &str = "ops&eng=1+2%;";
/// The `magic` value of a token challenge.
pub const CHALLENGE_MAGIC: &str = "1-a&b=c";
/// The challenge text, with a control character the client must strip.
pub const CHALLENGE_MESSAGE: &str = "Enter\u{7} the FortiToken code";
/// The hidden `magic` of the HTML form, as the page encodes it.
pub const FORM_MAGIC: &str = "4-5&6";

/// The second login step the fixture asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecondFactor {
    /// None: the password alone logs in.
    None,
    /// A `tokeninfo` challenge answered with `code`.
    Token {
        /// The code that passes.
        code: String,
    },
    /// A FortiToken push (`tokeninfo=ftm_push`) that the fixture approves or not after
    /// `delay`.
    Push {
        /// Whether the push is approved.
        approve: bool,
        /// How long the gateway holds the request.
        delay: Duration,
    },
    /// The HTML form 2FA (HTTP 401) answered with `code`.
    HtmlForm {
        /// The code that passes.
        code: String,
    },
    /// No challenge; the password must be followed by `code`.
    Appended {
        /// The code that must follow the password.
        code: String,
    },
}

/// How the fixture behaves.
#[derive(Debug, Clone)]
pub struct Script {
    /// Expected username.
    pub username: String,
    /// Expected password.
    pub password: String,
    /// Expected realm; `None` expects an empty one.
    pub realm: Option<String>,
    /// The second login step.
    pub second_factor: SecondFactor,
    /// The SAML id that `auth_id` accepts, once.
    pub saml_id: String,
    /// Body of `/remote/fortisslvpn_xml`.
    pub xml: String,
    /// Delay before answering every `logincheck`.
    pub login_delay: Duration,
    /// Accept TCP connections but never complete the TLS handshake.
    pub stall_handshake: bool,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            username: "alice".into(),
            password: "p&ss=w+rd%;".into(),
            realm: None,
            second_factor: SecondFactor::None,
            saml_id: "saml-id_0123.~".into(),
            xml: DEFAULT_XML.into(),
            login_delay: Duration::ZERO,
            stall_handshake: false,
        }
    }
}

/// What the fixture saw.
#[derive(Debug, Clone, Default)]
pub struct Counters {
    /// Session cookies issued.
    pub logins: u32,
    /// Sessions ended by `/remote/logout` with a live cookie.
    pub logouts: u32,
    /// `logincheck` requests.
    pub login_posts: u32,
    /// `auth_id` requests.
    pub saml_auth_ids: u32,
    /// `fortisslvpn_xml` requests.
    pub xml_fetches: u32,
    /// Every form posted to `logincheck`, decoded, in order.
    pub forms: Vec<Vec<(String, String)>>,
    /// The `User-Agent` of the last request.
    pub user_agent: Option<String>,
}

pub(super) struct Shared {
    pub(super) script: Script,
    pub(super) state: Mutex<State>,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) counters: Counters,
    pub(super) cookies: HashSet<String>,
    saml_used: bool,
}

impl Shared {
    pub(super) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn issue_cookie(&self) -> String {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).expect("OS RNG");
        let cookie: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let mut st = self.lock();
        st.cookies.insert(cookie.clone());
        st.counters.logins += 1;
        cookie
    }

    pub(super) fn valid(&self, cookie: Option<&str>) -> bool {
        cookie.is_some_and(|c| self.lock().cookies.contains(c))
    }
}

/// A running fixture gateway; stops when dropped.
pub struct Gateway {
    /// Where the portal listens.
    pub addr: SocketAddr,
    /// PEM of the CA that signed the portal certificate.
    pub ca_pem: String,
    shared: Arc<Shared>,
    accept: AbortHandle,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl Gateway {
    /// Starts a fixture on an ephemeral loopback port.
    pub async fn start(script: Script) -> Gateway {
        let (ca_pem, tls) = pki();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind fixture");
        let addr = listener.local_addr().expect("fixture address");
        let shared = Arc::new(Shared {
            script,
            state: Mutex::new(State::default()),
        });
        let acceptor = TlsAcceptor::from(tls);
        let task = tokio::spawn({
            let shared = Arc::clone(&shared);
            async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let shared = Arc::clone(&shared);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if shared.script.stall_handshake {
                            // Hold the connection open without a handshake.
                            let _held = tcp;
                            std::future::pending::<()>().await;
                        } else if let Ok(tls) = acceptor.accept(tcp).await {
                            serve(tls, shared).await;
                        }
                    });
                }
            }
        });
        Gateway {
            addr,
            ca_pem,
            shared,
            accept: task.abort_handle(),
        }
    }

    /// A snapshot of what the fixture saw.
    pub fn counters(&self) -> Counters {
        self.shared.lock().counters.clone()
    }

    /// Number of live sessions.
    pub fn live_sessions(&self) -> usize {
        self.shared.lock().cookies.len()
    }

    /// Issues a session cookie without a login, for injected-cookie tests.
    pub fn issue_cookie(&self) -> SecretString {
        SecretString::from(self.shared.issue_cookie())
    }

    /// A client configuration for this fixture with `auth`.
    pub fn config(&self, auth: Auth) -> FortiSslConfig {
        FortiSslConfig {
            gateway: GatewayAddr {
                host: self.addr.ip().to_string(),
                port: self.addr.port(),
            },
            ca_pem: self.ca_pem.clone(),
            server_name: SERVER_NAME.into(),
            realm: self.shared.script.realm.clone(),
            auth,
            ..FortiSslConfig::default()
        }
    }

    /// The password configuration the script accepts.
    pub fn password_auth(&self, otp: vpn_core::OtpMode) -> Auth {
        Auth::Password {
            username: self.shared.script.username.clone(),
            password: SecretString::from(self.shared.script.password.clone()),
            otp,
        }
    }
}

/// A throwaway CA and a server certificate for [`SERVER_NAME`].
fn pki() -> (String, Arc<ServerConfig>) {
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca.distinguished_name.push(DnType::CommonName, "fixture ca");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key).expect("ca certificate");
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().expect("server key");
    let mut leaf = CertificateParams::new(vec![SERVER_NAME.to_owned()]).expect("leaf params");
    leaf.distinguished_name
        .push(DnType::CommonName, SERVER_NAME);
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf.signed_by(&key, &issuer).expect("leaf certificate");
    let key_der = PrivateKeyDer::try_from(key.serialize_der()).expect("key der");
    let config = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            key_der,
        )
        .expect("server config");
    (ca_cert.pem(), Arc::new(config))
}

/// A request as the fixture reads it.
pub(super) struct Request {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: Vec<(String, String)>,
    pub(super) cookie: Option<String>,
    pub(super) user_agent: Option<String>,
    pub(super) body: Vec<u8>,
}

/// Reads one request; `None` on a closed or malformed connection.
pub(super) async fn read_request<S: AsyncRead + Unpin>(io: &mut S) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        if let httparse::Status::Complete(head) = req.parse(&buf).ok()? {
            let mut length = 0;
            let mut cookie = None;
            let mut user_agent = None;
            for h in req.headers.iter() {
                let v = String::from_utf8_lossy(h.value).trim().to_owned();
                if h.name.eq_ignore_ascii_case("content-length") {
                    length = v.parse().ok()?;
                } else if h.name.eq_ignore_ascii_case("cookie") {
                    cookie = v.strip_prefix("SVPNCOOKIE=").map(str::to_owned);
                } else if h.name.eq_ignore_ascii_case("user-agent") {
                    user_agent = Some(v);
                }
            }
            let target = req.path?.to_owned();
            let method = req.method?.to_owned();
            while buf.len() < head + length {
                let n = io.read(&mut chunk).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let (path, query) = target.split_once('?').unwrap_or((&target, ""));
            return Some(Request {
                method,
                path: path.to_owned(),
                query: decode_form(query.as_bytes()),
                cookie,
                user_agent,
                body: buf[head..head + length].to_vec(),
            });
        }
        let n = io.read(&mut chunk).await.ok()?;
        if n == 0 || buf.len() > 64 * 1024 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Decodes an urlencoded form.
pub fn decode_form(body: &[u8]) -> Vec<(String, String)> {
    if body.is_empty() {
        return Vec::new();
    }
    body.split(|&b| b == b'&')
        .map(|pair| {
            let eq = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
            let value = pair.get(eq + 1..).unwrap_or(&[]);
            (percent_decode(&pair[..eq]), percent_decode(value))
        })
        .collect()
}

fn percent_decode(s: &[u8]) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < s.len() => {
                let hex = std::str::from_utf8(&s[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Writes a response with `Content-Length`.
pub(super) async fn respond<S: AsyncWrite + Unpin>(
    io: &mut S,
    status: &str,
    headers: &[String],
    body: &[u8],
) {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for h in headers {
        out.push_str(h);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    let _ = io.write_all(&bytes).await;
    let _ = io.flush().await;
}

fn set_cookie(cookie: &str) -> String {
    format!("Set-Cookie: SVPNCOOKIE={cookie}; path=/; secure; httponly")
}

/// Serves one connection: one request, one response.
async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(mut io: S, shared: Arc<Shared>) {
    let Some(req) = read_request(&mut io).await else {
        return;
    };
    shared.lock().counters.user_agent = req.user_agent.clone();
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/remote/logincheck") => logincheck(&mut io, &shared, &req).await,
        ("GET", "/remote/saml/start") => {
            respond(&mut io, "200 OK", &[], b"<html>identity provider</html>").await;
        }
        ("GET", "/remote/saml/auth_id") => {
            shared.lock().counters.saml_auth_ids += 1;
            let id = req
                .query
                .iter()
                .find(|(n, _)| n == "id")
                .map(|(_, v)| v.as_str());
            let genuine = {
                let mut st = shared.lock();
                let ok = id == Some(shared.script.saml_id.as_str()) && !st.saml_used;
                st.saml_used |= ok;
                ok
            };
            if genuine {
                // The cookie arrives on a redirect, which the client follows.
                let cookie = shared.issue_cookie();
                let headers = [set_cookie(&cookie), "Location: /remote/landing".into()];
                respond(&mut io, "302 Found", &headers, b"").await;
            } else {
                respond(&mut io, "200 OK", &[], b"ret=0").await;
            }
        }
        ("GET", "/remote/landing") => respond(&mut io, "200 OK", &[], b"<html>ok</html>").await,
        ("GET", "/remote/fortisslvpn_xml") => {
            shared.lock().counters.xml_fetches += 1;
            if shared.valid(req.cookie.as_deref()) {
                let headers = ["Content-Type: text/xml".to_owned()];
                respond(&mut io, "200 OK", &headers, shared.script.xml.as_bytes()).await;
            } else {
                let headers = ["Location: /remote/login".to_owned()];
                respond(&mut io, "302 Found", &headers, b"").await;
            }
        }
        ("GET", "/remote/logout") => {
            {
                let mut st = shared.lock();
                if let Some(c) = &req.cookie
                    && st.cookies.remove(c)
                {
                    st.counters.logouts += 1;
                }
            }
            let headers = [
                "Set-Cookie: SVPNCOOKIE=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT".to_owned(),
            ];
            respond(&mut io, "200 OK", &headers, b"").await;
        }
        _ => respond(&mut io, "404 Not Found", &[], b"").await,
    }
}

fn field<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// The fields a token challenge echoes, with the values the fixture sent.
fn challenge_fields(push: bool) -> Vec<(&'static str, &'static str)> {
    vec![
        ("ret", "2"),
        ("reqid", "17"),
        ("polid", "1-1-2"),
        ("grp", CHALLENGE_GRP),
        ("portal", "full-access"),
        ("peer", "alice"),
        ("magic", CHALLENGE_MAGIC),
        ("tokeninfo", if push { "ftm_push" } else { "" }),
        ("chal_msg", CHALLENGE_MESSAGE),
    ]
}

async fn logincheck<S: AsyncWrite + Unpin>(io: &mut S, shared: &Shared, req: &Request) {
    let form = decode_form(&req.body);
    {
        let mut st = shared.lock();
        st.counters.login_posts += 1;
        st.counters.forms.push(form.clone());
    }
    tokio::time::sleep(shared.script.login_delay).await;
    let script = &shared.script;
    let realm = script.realm.as_deref().unwrap_or("");
    let names: Vec<&str> = form.iter().map(|(n, _)| n.as_str()).collect();
    let ok_cookie = |cookie: String| [set_cookie(&cookie)];

    // Second step of a token challenge.
    if field(&form, "code").is_some() || field(&form, "ftmpush").is_some() {
        let echoes = challenge_fields(false)
            .into_iter()
            .filter(|(n, _)| ["reqid", "polid", "grp", "portal", "peer"].contains(n))
            .all(|(n, v)| field(&form, n) == Some(v));
        let base = field(&form, "username") == Some(script.username.as_str())
            && field(&form, "realm") == Some(realm)
            && echoes;
        let pass = match &script.second_factor {
            SecondFactor::Token { code } => {
                base && field(&form, "code") == Some(code.as_str())
                    && names.last() == Some(&"magic")
                    && field(&form, "magic") == Some(CHALLENGE_MAGIC)
            }
            SecondFactor::Push { approve, delay } => {
                tokio::time::sleep(*delay).await;
                base && *approve
                    && field(&form, "ftmpush") == Some("1")
                    && field(&form, "code") == Some("")
                    && field(&form, "magic").is_none()
            }
            _ => false,
        };
        if pass {
            let cookie = shared.issue_cookie();
            respond(
                io,
                "200 OK",
                &ok_cookie(cookie),
                b"ret=1,redir=/remote/fortisslvpn",
            )
            .await;
        } else {
            respond(io, "200 OK", &[], b"ret=0").await;
        }
        return;
    }

    // Second step of the HTML form.
    if let SecondFactor::HtmlForm { code } = &script.second_factor
        && field(&form, "magic").is_some()
    {
        let pass = field(&form, "magic") == Some(FORM_MAGIC)
            && field(&form, "reqid") == Some("99")
            && field(&form, "grpid") == Some("0,1,")
            && field(&form, "credential") == Some(code.as_str());
        if pass {
            let cookie = shared.issue_cookie();
            respond(io, "200 OK", &ok_cookie(cookie), b"ret=1").await;
        } else {
            respond(io, "405 Method Not Allowed", &[], b"").await;
        }
        return;
    }

    let expected_password = match &script.second_factor {
        SecondFactor::Appended { code } => format!("{}{code}", script.password),
        _ => script.password.clone(),
    };
    let credentials = field(&form, "username") == Some(script.username.as_str())
        && field(&form, "credential") == Some(expected_password.as_str())
        && field(&form, "realm") == Some(realm)
        && field(&form, "ajax") == Some("1")
        && field(&form, "just_logged_in") == Some("1");
    if !credentials {
        respond(io, "405 Method Not Allowed", &[], b"").await;
        return;
    }
    match &script.second_factor {
        SecondFactor::None | SecondFactor::Appended { .. } => {
            let cookie = shared.issue_cookie();
            respond(
                io,
                "200 OK",
                &ok_cookie(cookie),
                b"ret=1,redir=/remote/fortisslvpn",
            )
            .await;
        }
        SecondFactor::Token { .. } | SecondFactor::Push { .. } => {
            let push = matches!(script.second_factor, SecondFactor::Push { .. });
            let body: Vec<String> = challenge_fields(push)
                .into_iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect();
            respond(io, "200 OK", &[], body.join(",").as_bytes()).await;
        }
        SecondFactor::HtmlForm { .. } => {
            let page = format!(
                "<html><body><form action=\"/remote/logincheck\" method=\"post\">\
                 <input type=\"hidden\" name=\"username\" value=\"{}\">\
                 <input type=hidden name=magic value=\"4-5&amp;6\">\
                 <INPUT TYPE='hidden' NAME='reqid' VALUE='99'>\
                 <input type=\"hidden\" name=\"grpid\" value=\"0,1,\">\
                 <input type=\"password\" name=\"credential\" value=\"\">\
                 <input type=\"submit\" name=\"submit\" value=\"Login\">\
                 </form></body></html>",
                script.username
            );
            respond(io, "401 Unauthorized", &[], page.as_bytes()).await;
        }
    }
}

/// What a fake browser sends to the SAML callback, and the status it got (`None` when
/// the connection failed).
pub async fn browser_callback(
    port: u16,
    path_and_query: &str,
    host: &str,
    sec_fetch_dest: Option<&str>,
) -> Option<u16> {
    let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.ok()?;
    let mut req =
        format!("GET {path_and_query} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test-browser\r\n");
    if let Some(dest) = sec_fetch_dest {
        req.push_str(&format!("Sec-Fetch-Dest: {dest}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.ok()?;
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await.ok()?;
    let text = String::from_utf8_lossy(&out);
    text.split(' ').nth(1)?.parse().ok()
}
