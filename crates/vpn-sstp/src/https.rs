//! Verified SSTP duplex POST (MS-SSTP §§3.2.4.1, 4.1).
use std::io::{Error, ErrorKind, Result};
use std::sync::Arc;
use std::time::Duration;

use ring::digest::{SHA256, digest};
use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;
use tokio_rustls::{TlsConnector, client::TlsStream};
use vpn_trust::{TrustStore, server_verifier};
use webpki::KeyUsage;

use super::{CONNECT_REQUEST, Call, Event, Zeroizing, packet_len};

const METHOD: &str = "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1";
const BAD: ErrorKind = ErrorKind::InvalidData;

/// The ring provider, passed explicitly so this library neither depends on nor
/// installs the process-wide default (which panics when both rustls providers are
/// compiled in). rustls deprecates ring for lacking post-quantum key exchange; the
/// workspace keeps it to avoid the aws-lc-rs C toolchain (ADR 0006).
#[expect(deprecated, reason = "workspace uses the ring provider; see ADR 0006")]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn client_config(trust: Arc<TrustStore>) -> Result<ClientConfig> {
    let provider = provider();
    let verifier = server_verifier(trust, provider.clone());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| Error::from(BAD))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // Every connection verifies the gateway's certificate. The crypto binding takes that
    // certificate, and TLS 1.2 without Extended Master Secret is only safe without
    // resumed sessions.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Whether rustls refused a record after the TLS handshake: a bad MAC, or a malformed
/// or out-of-place record. Records are not authenticated until decrypted, so an
/// on-path attacker can cause this by injecting one; it is lost transport, not a
/// gateway decision. An alert the gateway sent is protected after the handshake and
/// is not included, nor is a certificate failure. TLS errors of the EAP-TLS peer lose
/// their rustls source in [`eap_error`], so only the outer stream can match.
pub(crate) fn is_unauthenticated_record(error: &Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|tls| {
            !matches!(
                tls,
                rustls::Error::AlertReceived(_)
                    | rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented
            )
        })
}

/// Why the outer TLS connection failed, when TLS itself refused it. A gateway without an
/// AEAD cipher suite, such as RouterOS 6, answers with a bare handshake failure, so that
/// alert is explained.
pub(crate) fn tls_refusal(error: &Error) -> Option<String> {
    let tls = error.get_ref()?.downcast_ref::<rustls::Error>()?;
    Some(match tls {
        rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure) => {
            "the gateway probably accepts none of our cipher suites; this client requires TLS \
             1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305, or TLS 1.3"
                .into()
        }
        other => printable(other),
    })
}

/// An error of the EAP-TLS exchange inside the tunnel. The server that sent it is not the
/// gateway and may be another machine, and it speaks inside the authenticated outer stream:
/// its TLS errors are refusals, never damaged transport or a fault of the outer connection.
pub(crate) fn eap_error(error: Error) -> Error {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(tls) => Error::new(
            ErrorKind::PermissionDenied,
            format!("EAP-TLS: {}", printable(tls)),
        ),
        None => error,
    }
}

/// The text of a TLS error for a log or terminal. It can quote names from the peer's
/// certificate, which the peer chooses.
fn printable(tls: &rustls::Error) -> String {
    const MAX: usize = 200;
    let text = tls.to_string();
    let clean = |c: char| {
        if c == ' ' || c.is_ascii_graphic() {
            c
        } else {
            '?'
        }
    };
    let mut out: String = text.chars().take(MAX).map(clean).collect();
    if text.chars().nth(MAX).is_some() {
        out.push_str("...");
    }
    out
}

/// After the TLS handshake, reports a refused record as an interrupted connection,
/// like a reset, so the attempt can be retried. Other errors pass through.
pub(crate) fn interrupted_by_record(error: Error) -> Error {
    if is_unauthenticated_record(&error) {
        Error::new(ErrorKind::ConnectionAborted, error)
    } else {
        error
    }
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    while buf.len() < 8192 {
        buf.push(stream.read_u8().await?);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    Err(Error::from(BAD))
}

pub(crate) fn validate_response(buf: &[u8]) -> Result<()> {
    let mut slots = [httparse::EMPTY_HEADER; 32];
    let mut res = httparse::Response::new(&mut slots);
    if res.parse(buf) != Ok(httparse::Status::Complete(buf.len())) || res.version != Some(1) {
        return Err(Error::from(BAD));
    }
    match res.code {
        Some(200) => {}
        // The web front end is up before the service behind it, as after a restart. Windows
        // then says 401 for a moment; no login has been sent yet, that is up to PPP.
        Some(401 | 502..=504) => return Err(Error::from(std::io::ErrorKind::ConnectionAborted)),
        _ => return Err(Error::from(BAD)),
    }
    let mut length = false;
    for header in res.headers {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Error::from(BAD));
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if length || header.value != b"18446744073709551615" {
                return Err(Error::from(BAD));
            }
            length = true;
        }
    }
    length.then_some(()).ok_or(Error::from(BAD))
}

pub(crate) async fn read_frame(io: &mut (impl AsyncRead + Unpin)) -> Result<Zeroizing<Vec<u8>>> {
    let mut header = [0; 4];
    io.read_exact(&mut header).await?;
    let mut buf = Zeroizing::new(vec![0; packet_len(header).map_err(|_| Error::from(BAD))?]);
    buf[..4].copy_from_slice(&header);
    io.read_exact(&mut buf[4..]).await?;
    Ok(buf)
}

fn request(host: &str) -> Result<String> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::other("correlation ID"))?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let hex = format!("{:032X}", u128::from_be_bytes(id));
    let guid = format!(
        "{{{}-{}-{}-{}-{}}}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    );
    Ok(format!(
        "{METHOD}\r\nHost: {host}\r\nContent-Length: {}\r\nSSTPCORRELATIONID: {guid}\r\n\r\n",
        u64::MAX
    ))
}

pub(crate) async fn open<S: AsyncRead + AsyncWrite + Unpin>(
    channel: S,
    ca: CertificateDer<'static>,
    host: &str,
    port: u16,
) -> Result<(BufReader<TlsStream<S>>, Call)> {
    let trust = Arc::new(TrustStore::from_der(&ca).map_err(|e| Error::new(BAD, e))?);
    let config = client_config(trust.clone())?;
    let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::from(BAD))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, channel)
        .await?;
    // Handshake failures stay as they are; from here on, see `interrupted_by_record`.
    call(tls, trust, host, port)
        .await
        .map_err(interrupted_by_record)
}

/// Verifies the server certificate's usage, then runs the HTTP request and the SSTP
/// call connect on the established TLS stream.
async fn call<S: AsyncRead + AsyncWrite + Unpin>(
    tls: TlsStream<S>,
    trust: Arc<TrustStore>,
    host: &str,
    port: u16,
) -> Result<(BufReader<TlsStream<S>>, Call)> {
    let (leaf, intermediates) = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.split_first())
        .ok_or(Error::from(BAD))?;
    // Rustls has already verified TLS, the configured CA, revocation and hostname. In
    // addition require an explicit ServerAuth EKU, not an omitted extension.
    const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
    trust
        .verify(
            leaf,
            webpki::ALL_VERIFICATION_ALGS,
            intermediates,
            UnixTime::now(),
            KeyUsage::required(SERVER_AUTH),
        )
        .map_err(|_| Error::from(BAD))?;
    let leaf_hash = digest(&SHA256, leaf.as_ref())
        .as_ref()
        .try_into()
        .map_err(|_| Error::from(BAD))?;
    let mut io = BufReader::new(tls);
    let mut authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port != 443 {
        authority.push_str(&format!(":{port}"));
    }
    io.write_all(request(&authority)?.as_bytes()).await?;
    io.flush().await?;
    let response = timeout(Duration::from_secs(60), read_head(&mut io)).await??;
    validate_response(&response)?;
    io.write_all(&CONNECT_REQUEST).await?;
    io.flush().await?;
    let mut call = Call::new(leaf_hash);
    let ack = timeout(Duration::from_secs(60), read_frame(&mut io)).await??;
    if !matches!(call.receive(&ack), Ok(Event::Authenticate)) {
        return Err(Error::from(BAD));
    }
    Ok((io, call))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tls_refusal_says_why_and_other_errors_do_not_match() {
        let tls = |e: rustls::Error| tls_refusal(&Error::new(BAD, e));
        let alert = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
        assert!(tls(alert).unwrap().contains("cipher suites"));
        let expired = rustls::Error::InvalidCertificate(rustls::CertificateError::Expired);
        assert!(tls(expired).unwrap().contains("certificate"));
        assert_eq!(tls_refusal(&Error::from(BAD)), None);
    }

    #[test]
    fn names_from_a_certificate_cannot_flood_or_control_the_terminal() {
        let mut presented = vec!["DnsName(\"a\u{1b}[2J\nerror: forged\u{202e}\")".to_string()];
        presented.extend((0..900).map(|n| format!("DnsName(\"{n}.test\")")));
        let error =
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForNameContext {
                expected: SERVER.try_into().unwrap(),
                presented,
            });
        let text = tls_refusal(&Error::new(BAD, error)).unwrap();
        assert!(text.contains(SERVER) && text.len() <= 203, "{text}");
        assert!(text.chars().all(|c| c == ' ' || c.is_ascii_graphic()));
    }

    #[test]
    fn tls_errors_inside_eap_are_refusals_that_do_not_name_the_gateway() {
        for inner in [
            rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
            rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType),
        ] {
            let error = eap_error(Error::new(BAD, inner));
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert!(error.to_string().starts_with("EAP-TLS: "));
            assert!(!is_unauthenticated_record(&error));
            assert_eq!(tls_refusal(&error), None);
        }
        assert_eq!(eap_error(Error::from(BAD)).kind(), BAD);
    }

    #[test]
    fn only_refused_records_become_interruptions() {
        let tls = |e: rustls::Error| Error::new(BAD, e);
        for record in [
            tls(rustls::Error::DecryptError),
            tls(rustls::Error::InvalidMessage(
                rustls::InvalidMessage::InvalidContentType,
            )),
        ] {
            assert_eq!(
                interrupted_by_record(record).kind(),
                ErrorKind::ConnectionAborted
            );
        }
        for kept in [
            tls(rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure,
            )),
            tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            )),
            tls(rustls::Error::NoCertificatesPresented),
            Error::from(BAD),
        ] {
            assert_eq!(interrupted_by_record(kept).kind(), BAD);
        }
    }
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::{ServerConfig, pki_types::PrivateKeyDer};
    use tokio::io::duplex;
    use tokio_rustls::TlsAcceptor;
    const SERVER: &str = "sstp.test";
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n";
    fn pki(eku: bool) -> (TlsAcceptor, CertificateDer<'static>, [u8; 32]) {
        let (acceptor, trusted, hash, _) = pki_with_crls(eku);
        (acceptor, trusted, hash)
    }

    /// Also the lists of the CA: fresh and empty, revoking the server, and stale.
    fn pki_with_crls(eku: bool) -> (TlsAcceptor, CertificateDer<'static>, [u8; 32], [Vec<u8>; 3]) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let trusted = ca.self_signed(&ca_key).unwrap().der().clone();
        let mut params = CertificateParams::new(vec![SERVER.into()]).unwrap();
        if eku {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        }
        let leaf_key = KeyPair::generate().unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let leaf = params.signed_by(&leaf_key, &issuer).unwrap().der().clone();
        let crl = |revoked: &[&[u8]], days| {
            vpn_trust::testing::crl(&issuer, revoked, days)
                .der()
                .to_vec()
        };
        let crls = [crl(&[], 5), crl(&[&leaf], 5), crl(&[], -1)];
        let hash = digest(&SHA256, leaf.as_ref()).as_ref().try_into().unwrap();
        let key = PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();
        let config = ServerConfig::builder_with_provider(super::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        (TlsAcceptor::from(Arc::new(config)), trusted, hash, crls)
    }

    #[tokio::test]
    async fn verified_tls_to_duplex_post_to_ppp_and_disconnect() {
        let (client, server) = duplex(2048);
        let (acceptor, ca, leaf) = pki(true);
        let peer = async {
            let mut io = BufReader::new(acceptor.accept(server).await.unwrap());
            let input = String::from_utf8(read_head(&mut io).await.unwrap()).unwrap();
            assert!(input.starts_with(&format!("{METHOD}\r\nHost: {SERVER}\r\n")));
            assert!(input.contains("Content-Length: 18446744073709551615\r\n"));
            assert!(input.contains("SSTPCORRELATIONID: {"));
            io.write_all(RESPONSE).await.unwrap();
            io.flush().await.unwrap();
            assert_eq!(&**read_frame(&mut io).await.unwrap(), &CONNECT_REQUEST);
            let mut ack = vec![0x10, 1, 0, 48, 0, 2, 0, 1, 0, 4, 0, 40, 0, 0, 0, 2];
            ack.extend_from_slice(&[11; 32]);
            // A record boundary bisects the header, then two frames coalesce.
            io.write_all(&ack[..2]).await.unwrap();
            io.flush().await.unwrap();
            ack.extend_from_slice(&[0x10, 0, 0, 12, 0xff, 3, 0xc0, 0x21, 1, 1, 0, 4]);
            io.write_all(&ack[2..]).await.unwrap();
            io.flush().await.unwrap();
            let bound = read_frame(&mut io).await.unwrap();
            assert_eq!(&bound[16..48], &[11; 32]);
            assert_eq!(&bound[48..80], &leaf);
            let close = read_frame(&mut io).await.unwrap();
            assert_eq!(&close[4..6], &[0, 6]);
            io.write_all(&[0x10, 1, 0, 8, 0, 7, 0, 0]).await.unwrap();
            io.flush().await.unwrap();
        };
        let user = async {
            let (mut io, mut call) = open(client, ca, SERVER, 443).await.unwrap();
            let lcp = read_frame(&mut io).await.unwrap();
            assert!(matches!(call.receive(&lcp), Ok(Event::Ppp(p)) if p == &lcp[4..]));
            // A synthetic, local PPP success event. NOT a live PPP authenticator.
            let packet = call.bind(&Zeroizing::new([8; 32])).unwrap();
            io.write_all(&packet).await.unwrap();
            io.write_all(&call.disconnect().unwrap()).await.unwrap();
            io.flush().await.unwrap();
            assert!(matches!(
                call.receive(&read_frame(&mut io).await.unwrap()),
                Ok(Event::Disconnected)
            ));
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(peer, user);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tls_must_match_gateway_ca_hostname_and_explicit_server_auth_before_post() {
        for (host, trusted, eku) in [
            (SERVER, false, true),
            ("elsewhere.test", true, true),
            (SERVER, true, false),
        ] {
            let (client, server) = duplex(4096);
            let (acceptor, ca, _) = pki(eku);
            let roots = if trusted { ca } else { pki(true).1 };
            let peer = async {
                if let Ok(mut tls) = acceptor.accept(server).await {
                    assert!(tls.read_u8().await.is_err());
                }
            };
            timeout(Duration::from_secs(5), async {
                let (_, result) = tokio::join!(peer, open(client, roots, host, 443));
                assert!(result.is_err());
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn revocation_and_ca_validity_are_checked_before_post() {
        let (acceptor, ca, _, [fresh, revoked, stale]) = pki_with_crls(true);
        let (_, _, _, [foreign, ..]) = pki_with_crls(true);
        let expired = vpn_trust::testing::expired_ca().der().to_vec();
        let with = |crl: &[u8]| [&ca[..], crl].concat();
        for (trust, refusal) in [
            (with(&fresh), None),
            (with(&revoked), Some("Revoked")),
            (with(&stale), Some("revocation list expired")),
            // The test CAs share one empty name, so this list fails on its signature.
            (with(&foreign), Some("BadSignature")),
            (expired, Some("CA certificate has expired")),
        ] {
            let (client, server) = duplex(4096);
            let acceptor = acceptor.clone();
            let peer = async {
                let mut tls = acceptor.accept(server).await.ok()?;
                let head = read_head(&mut tls).await.ok()?;
                Some(head.starts_with(METHOD.as_bytes()))
            };
            let (posted, result) = timeout(Duration::from_secs(5), async {
                tokio::join!(peer, open(client, trust.into(), SERVER, 443))
            })
            .await
            .unwrap();
            // The peer never answers the request, so even an accepted call ends.
            let error = result.err().unwrap();
            match refusal {
                None => assert_eq!(posted, Some(true)),
                Some(why) => {
                    assert_eq!(posted, None);
                    let text = tls_refusal(&error).expect("a TLS refusal");
                    assert!(text.contains(why), "{text}");
                    assert!(!is_unauthenticated_record(&error));
                }
            }
        }
    }

    /// MikroTik RouterOS 7 answers the duplex request with a status line that has no
    /// reason phrase and no space after the code, captured from RouterOS 7.24.8.
    #[test]
    fn routeros_status_line_without_a_reason_opens_the_call() {
        let routeros = b"HTTP/1.1 200\r\nContent-Length: 18446744073709551615\r\n\
            Server: MikroTik-SSTP\r\nDate: Tue, 22 Dec 2026 05:37:33 GMT\r\n\r\n";
        assert!(validate_response(routeros).is_ok());
    }

    #[test]
    fn only_a_successful_duplex_response_opens_the_call() {
        assert!(validate_response(RESPONSE).is_ok());
        for response in [
            "HTTP/1.1 302 Found\r\nContent-Length: 18446744073709551615\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nContent-Length: 18446744073709551615\r\n\r\n",
        ] {
            assert!(validate_response(response.as_bytes()).is_err());
        }
        // Only these say that the service behind the front end is not up yet.
        for (code, kind) in [
            (403, BAD),
            (500, BAD),
            (401, ErrorKind::ConnectionAborted),
            (502, ErrorKind::ConnectionAborted),
            (503, ErrorKind::ConnectionAborted),
        ] {
            let response = format!("HTTP/1.1 {code} No\r\nContent-Length: 0\r\n\r\n");
            let refused = validate_response(response.as_bytes()).unwrap_err();
            assert_eq!(refused.kind(), kind, "{code}");
        }
    }
}
