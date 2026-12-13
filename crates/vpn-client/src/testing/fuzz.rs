//! Entry points for coverage-guided fuzzing.
//!
//! Each target feeds untrusted bytes to the parser the client runs on a profile file or
//! a DNS server's answer, ignores the result and never relaxes a check. Nothing here
//! does I/O.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::OnceLock;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};

use crate::Profile;
use crate::dns;
use crate::profile::FileKind;

/// Name of the profile every fuzz input is parsed as.
const PROFILE_NAME: &str = "company";
/// Directory key files resolve against; never opened.
const PROFILE_DIR: &str = "/nonexistent/profiles";
/// Key text used when the input does not supply one: 32 bytes of `0x01`.
pub const DEFAULT_PRIVATE_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
/// Preshared key text used when the input does not supply one: 32 bytes of `0x02`.
pub const DEFAULT_PRESHARED_KEY: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
/// Peer public key of the seed profiles: 32 bytes of `0x03`.
const SEED_PEER_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

/// Transaction id of the fixed DNS question.
pub const DNS_ID: u16 = 0x5a17;
/// Name of the fixed DNS question.
pub const DNS_NAME: &str = "inline.test.";

fn dns_name() -> &'static Name {
    static NAME: OnceLock<Name> = OnceLock::new();
    NAME.get_or_init(|| Name::from_ascii(DNS_NAME).expect("valid name"))
}

/// A profile file and the files it names, from bytes alone. The input is
/// `profile NUL file NUL file ...`: each file the conversion reads takes the next part,
/// in the order it reads them, and gets a valid file of its kind once the parts run out,
/// so an input can reach the checks after the files are decoded. A part over the kind's
/// size limit is refused, as when it is read from disk.
pub fn profile_toml(data: &[u8]) {
    let _ = convert_profile(data);
}

/// The configuration [`profile_toml`] builds from `data`, or `None` where it stops.
fn convert_profile(data: &[u8]) -> Option<Result<crate::ConnectConfig, crate::Error>> {
    let mut parts = data.split(|&b| b == 0);
    let text = std::str::from_utf8(parts.next()?).ok()?;
    let profile = Profile::from_text(Path::new(PROFILE_DIR), PROFILE_NAME, text).ok()?;
    #[cfg(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    ))]
    return Some(profile.connect_config_with(&mut |path, field, kind| {
        let raw = parts.next().unwrap_or_else(|| default_file(field, kind));
        if raw.len() > kind.limit() {
            return Err(kind.too_large(path));
        }
        Ok(zeroize::Zeroizing::new(raw.to_vec()))
    }));
    #[cfg(not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )))]
    {
        let _ = (profile, parts);
        None
    }
}

/// A valid file of `kind` for `field`.
#[cfg_attr(
    not(any(
        feature = "wireguard",
        feature = "openvpn",
        feature = "ipsec",
        feature = "sstp"
    )),
    allow(dead_code)
)]
fn default_file(field: &str, kind: FileKind) -> &'static [u8] {
    let pki = super::pki::profile_pki();
    match kind {
        FileKind::WireGuardKey if field == "private_key_file" => DEFAULT_PRIVATE_KEY.as_bytes(),
        FileKind::WireGuardKey => DEFAULT_PRESHARED_KEY.as_bytes(),
        FileKind::Certificate if field == "cert_file" => pki.client_cert_pem.as_bytes(),
        FileKind::Certificate => pki.ca_pem.as_bytes(),
        FileKind::PrivateKey => pki.client_key_pem.as_bytes(),
        FileKind::StaticKey => pki.static_key.as_bytes(),
        FileKind::Password { .. } => b"fuzz-password\n",
    }
}

/// An `.ovpn` file and the files it names, from bytes alone, through the importer: the
/// input is `ovpn NUL file NUL file ...`, and each file directive the importer reads
/// takes the next part, or a valid file of its kind once the parts run out. A part over
/// the directive's limit is refused, as when it is read from disk.
#[cfg(feature = "openvpn")]
pub fn ovpn_import(data: &[u8]) {
    let _ = import_ovpn(data);
}

/// The import [`ovpn_import`] runs on `data`.
#[cfg(feature = "openvpn")]
fn import_ovpn(data: &[u8]) -> Result<crate::ovpn::Imported, crate::Error> {
    let mut parts = data.split(|&b| b == 0);
    let text = parts.next().unwrap_or_default();
    let options = crate::ovpn::ImportOptions {
        name: PROFILE_NAME,
        insecure_any_server_name: false,
        username: None,
    };
    crate::ovpn::import(text, &options, &mut |req: &crate::ovpn::FileRequest<'_>| {
        let raw = parts
            .next()
            .unwrap_or_else(|| default_ovpn_file(req.directive));
        if raw.len() > req.limit {
            return Err(crate::Error::Profile(format!(
                "{} file is too large",
                req.directive
            )));
        }
        Ok(zeroize::Zeroizing::new(raw.to_vec()))
    })
}

/// A valid file for the `.ovpn` file directive `directive`.
#[cfg(feature = "openvpn")]
fn default_ovpn_file(directive: &str) -> &'static [u8] {
    let pki = super::pki::profile_pki();
    match directive {
        "ca" => pki.ca_pem.as_bytes(),
        "cert" => pki.client_cert_pem.as_bytes(),
        "key" => pki.client_key_pem.as_bytes(),
        "auth-user-pass" => b"fuzz-user\nfuzz-password\n",
        _ => pki.static_key.as_bytes(),
    }
}

/// A DNS server's answer to the fixed `A` question for [`DNS_NAME`] with id [`DNS_ID`]:
/// decoding and the echo checks, then, for an accepted message, the RCODE
/// classification and CNAME walk.
pub fn dns_answer(data: &[u8]) {
    let name = dns_name();
    if let Some(msg) = dns::decode_and_validate(data, DNS_ID, name, RecordType::A) {
        let mut visited = vec![name.clone()];
        let mut hops = 0;
        let _ = dns::classify_and_extract(&msg, name, RecordType::A, &mut visited, &mut hops);
    }
}

fn seed_profile(protocol: &str, extra_wireguard: &str) -> String {
    format!(
        r#"protocol = "{protocol}"

[wireguard]
private_key_file = "company.key"
addresses = ["10.99.0.2/32"]
dns = []
mtu = 1420
{extra_wireguard}

[wireguard.peer]
public_key = "{SEED_PEER_KEY}"
preshared_key_file = "company.psk"
endpoint = "203.0.113.10:51820"
allowed_ips = ["10.99.0.0/24"]
persistent_keepalive = 25
"#
    )
}

/// An OpenVPN profile with a client certificate and tls-crypt.
const OPENVPN_SEED: &str = r#"protocol = "openvpn"

[openvpn]
remotes = ["vpn1.example.com:1194", "203.0.113.7:1194"]
ca_file = "company-ca.pem"
cert_file = "client.pem"
key_file = "client.key"
verify_x509_name = "vpn.example.com"
tls_crypt_key_file = "tc.key"
reneg_sec = 3600
mtu = 1400
"#;

/// An OpenVPN profile with a username and password and no client certificate.
const OPENVPN_USER_AUTH_SEED: &str = r#"protocol = "openvpn"

[openvpn]
remotes = ["vpn.example.com:1194"]
ca_file = "company-ca.pem"
verify_x509_name = "vpn.example.com"

[openvpn.user_auth]
username = "alice"
password_file = "alice.pass"
"#;

/// An OpenVPN profile with tls-auth and a prompted password.
const OPENVPN_TLS_AUTH_SEED: &str = r#"protocol = "openvpn"

[openvpn]
remotes = ["[2001:db8::1]:1194"]
ca_file = "company-ca.pem"
cert_file = "client.pem"
key_file = "client.key"
insecure_any_server_name = true
tls_auth_key_file = "ta.key"
tls_auth_digest = "SHA256"

[openvpn.user_auth]
username = "alice"
"#;

/// An IPsec profile with a password file and a one-time code.
const IPSEC_SEED: &str = r#"protocol = "ipsec"

[ipsec]
gateway = "vpn.example.com:4500"
gateway_id = "vpn.example.com"
ca_file = "gw-ca.pem"
eap_identity = "alice@example.com"
password_file = "alice.pass"
otp = "append"
dpd_interval_secs = 30
mtu = 1400
"#;

/// An IPsec profile with a prompted password and the FortiGate settings.
const IPSEC_PROMPT_SEED: &str = r#"protocol = "ipsec"

[ipsec]
gateway = "192.0.2.1:4500"
gateway_id = "192.0.2.1"
ca_file = "gw-ca.pem"
eap_identity = "alice@example.com"
fortigate_compat = true
push_wait_secs = 30
"#;

/// Certificate-only SSTP with distinct outer and inner server names.
#[cfg(feature = "sstp")]
const SSTP_SEED: &str = r#"protocol = "sstp"

[sstp]
endpoint = "192.0.2.55:443"
gateway_name = "sstp.test"
gateway_ca_file = "gateway.pem"
eap_identity = "anonymous"
eap_server_name = "auth.test"
eap_ca_file = "auth.pem"
cert_file = "client.pem"
key_file = "client.key"
routes = ["10.0.1.0/24"]
"#;

/// A provider-style `.ovpn` with every file by path, tls-crypt and ignored directives.
#[cfg(feature = "openvpn")]
const OVPN_FILES_SEED: &str = "client
dev tun
proto udp
remote vpn1.example.com 1194
remote 203.0.113.7 1195 udp
remote 2001:db8::1 1194 udp6
resolv-retry infinite
nobind
persist-key
persist-tun
ca ca.crt
cert client.crt
key client.key
tls-crypt tc.key
remote-cert-tls server
verify-x509-name vpn.example.com name
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-version-min 1.2
reneg-sec 0
verb 3
";

/// A username-and-password `.ovpn` with tls-auth, a BOM, CRLF, quoting and optional
/// directives.
#[cfg(feature = "openvpn")]
const OVPN_AUTH_SEED: &str = "\u{feff}# provider profile\r
--client\r
dev tun\r
port 443\r
remote \"vpn.example.com\" ; comment\r
ca 'ca.crt'\r
tls-auth ta.key 1\r
auth SHA256\r
auth-user-pass \"login.txt\"\r
auth-nocache\r
verify-x509-name \"vpn.example.com\" name\r
tun-mtu 1400\r
setenv opt connect-retry-max 3\r
ignore-unknown-option register-dns\r
register-dns\r
comp-lzo no\r
";

/// Inline blocks, an `[inline]` marker and a refused directive.
#[cfg(feature = "openvpn")]
const OVPN_INLINE_SEED: &str = "client
remote vpn.example.com 1194
key-direction 1
tls-auth [inline]
<ca>
not a certificate
</ca>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
00
-----END OpenVPN Static key V1-----
</tls-auth>
<connection>
remote other.example 1194
</connection>
";

fn fqdn(s: &str) -> Name {
    let mut n = Name::from_ascii(s).expect("valid name");
    n.set_fqdn(true);
    n
}

fn reply(rcode: ResponseCode, answers: Vec<Record>, authorities: Vec<Record>) -> Message {
    let mut msg = Message::new(DNS_ID, MessageType::Response, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.metadata.recursion_available = true;
    msg.metadata.response_code = rcode;
    let mut query = Query::query(dns_name().clone(), RecordType::A);
    query.set_query_class(DNSClass::IN);
    msg.add_query(query);
    for r in answers {
        msg.add_answer(r);
    }
    for r in authorities {
        msg.add_authority(r);
    }
    msg
}

fn wire(msg: &Message) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    let mut enc = BinEncoder::new(&mut out);
    msg.emit(&mut enc).expect("encode DNS message");
    out
}

fn a(name: &str, last: u8) -> Record {
    Record::from_rdata(fqdn(name), 60, RData::A(A(Ipv4Addr::new(10, 99, 0, last))))
}

fn cname(owner: &str, target: &str) -> Record {
    Record::from_rdata(fqdn(owner), 60, RData::CNAME(CNAME(fqdn(target))))
}

fn soa(owner: &str) -> Record {
    Record::from_rdata(
        fqdn(owner),
        60,
        RData::SOA(SOA::new(
            fqdn("ns1.test."),
            fqdn("admin.test."),
            1,
            3600,
            600,
            86400,
            60,
        )),
    )
}

/// Seed inputs per target: the integration tests' profile file and the answers their
/// in-process DNS server sends, rebuilt for the fixed question.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();

    let with_keys = |text: String| {
        [
            text.as_bytes(),
            DEFAULT_PRIVATE_KEY.as_bytes(),
            DEFAULT_PRESHARED_KEY.as_bytes(),
        ]
        .join(&0u8)
    };
    out.push(("profile_toml", seed_profile("wireguard", "").into_bytes()));
    out.push(("profile_toml", with_keys(seed_profile("wireguard", ""))));
    out.push((
        "profile_toml",
        seed_profile(
            "wireguard",
            &format!("private_key = \"{DEFAULT_PRIVATE_KEY}\""),
        )
        .into_bytes(),
    ));
    out.push(("profile_toml", seed_profile("openvpn", "").into_bytes()));
    for text in [
        OPENVPN_SEED,
        OPENVPN_USER_AUTH_SEED,
        OPENVPN_TLS_AUTH_SEED,
        IPSEC_SEED,
        IPSEC_PROMPT_SEED,
        #[cfg(feature = "sstp")]
        SSTP_SEED,
    ] {
        out.push(("profile_toml", text.as_bytes().to_vec()));
    }
    out.push((
        "profile_toml",
        b"protocol = \"wireguard\"\n\n[wireguard.peer]\npublic_key = \"SECRETMARKERxyz\"\nmtu = = 1\n"
            .to_vec(),
    ));

    #[cfg(feature = "openvpn")]
    for text in [OVPN_FILES_SEED, OVPN_AUTH_SEED, OVPN_INLINE_SEED] {
        out.push(("ovpn_import", text.as_bytes().to_vec()));
    }

    let answers = [
        reply(
            ResponseCode::NoError,
            vec![a("inline.test.", 10), a("inline.test.", 10)],
            vec![],
        ),
        reply(
            ResponseCode::NoError,
            vec![
                a("unrelated.test.", 250),
                cname("inline.test.", "mid.test."),
                cname("mid.test.", "final.test."),
                a("final.test.", 42),
            ],
            vec![],
        ),
        reply(
            ResponseCode::NoError,
            vec![cname("inline.test.", "target.test.")],
            vec![],
        ),
        reply(
            ResponseCode::NoError,
            vec![
                cname("inline.test.", "loop2.test."),
                cname("loop2.test.", "inline.test."),
            ],
            vec![],
        ),
        reply(
            ResponseCode::NoError,
            vec![cname("inline.test.", "other.test."), a("inline.test.", 44)],
            vec![],
        ),
        reply(
            ResponseCode::NoError,
            vec![
                cname("inline.test.", "a.test."),
                cname("inline.test.", "b.test."),
            ],
            vec![],
        ),
        reply(
            ResponseCode::NoError,
            vec![Record::from_rdata(
                fqdn("inline.test."),
                60,
                RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
            )],
            vec![soa("test.")],
        ),
        reply(ResponseCode::NoError, vec![], vec![soa("test.")]),
        reply(
            ResponseCode::NoError,
            vec![],
            vec![Record::from_rdata(
                fqdn("test."),
                60,
                RData::NS(NS(fqdn("ns1.test."))),
            )],
        ),
        reply(ResponseCode::NXDomain, vec![], vec![]),
        reply(ResponseCode::ServFail, vec![a("inline.test.", 9)], vec![]),
    ];
    out.extend(answers.iter().map(|m| ("dns_answer", wire(m))));
    let mut trailing = wire(&answers[0]);
    trailing.push(0xff);
    out.push(("dns_answer", trailing));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(target: &str, entry: fn(&[u8])) {
        let seeds: Vec<Vec<u8>> = seeds()
            .into_iter()
            .filter(|(t, _)| *t == target)
            .map(|(_, s)| s)
            .collect();
        assert!(!seeds.is_empty(), "no seeds for {target}");
        let junk = [Vec::new(), vec![0], vec![0xff; 64]];
        for input in seeds.iter().chain(&junk) {
            entry(input);
        }
    }

    #[test]
    fn profile_entry_survives_seeds_and_junk() {
        run("profile_toml", profile_toml);
    }

    #[cfg(feature = "sstp")]
    #[test]
    fn sstp_seed_builds_a_certificate_configuration_in_memory() {
        assert!(matches!(
            convert_profile(SSTP_SEED.as_bytes()),
            Some(Ok(crate::ConnectConfig::Sstp(_)))
        ));
    }

    #[cfg(feature = "openvpn")]
    #[test]
    fn ovpn_entry_survives_seeds_and_junk() {
        run("ovpn_import", ovpn_import);
    }

    /// The path and auth seeds import, so the fuzzer starts past the directive table.
    #[cfg(feature = "openvpn")]
    #[test]
    fn ovpn_seeds_reach_an_import() {
        for seed in [OVPN_FILES_SEED, OVPN_AUTH_SEED] {
            let imported = import_ovpn(seed.as_bytes()).expect("seed imports");
            assert!(!imported.warnings.is_empty());
        }
        assert!(import_ovpn(OVPN_INLINE_SEED.as_bytes()).is_err());
    }

    #[test]
    fn dns_entry_survives_seeds_and_junk() {
        run("dns_answer", dns_answer);
    }

    /// Every protocol has a seed that reaches a valid configuration, so the fuzzer
    /// starts past the file checks of each.
    #[cfg(all(feature = "wireguard", feature = "openvpn", feature = "ipsec"))]
    #[test]
    fn seeds_reach_a_valid_configuration_for_every_protocol() {
        let mut reached = Vec::new();
        for (_, seed) in seeds().iter().filter(|(t, _)| *t == "profile_toml") {
            match convert_profile(seed) {
                Some(Ok(crate::ConnectConfig::WireGuard(_))) => reached.push("wireguard"),
                Some(Ok(crate::ConnectConfig::OpenVpn(_))) => reached.push("openvpn"),
                Some(Ok(crate::ConnectConfig::Ipsec(_))) => reached.push("ipsec"),
                _ => {}
            }
        }
        for protocol in ["wireguard", "openvpn", "ipsec"] {
            assert!(reached.contains(&protocol), "{protocol}: {reached:?}");
        }
        assert!(reached.iter().filter(|p| **p == "openvpn").count() >= 3);
        assert!(reached.iter().filter(|p| **p == "ipsec").count() >= 2);
    }

    #[cfg(feature = "openvpn")]
    #[test]
    fn a_file_part_over_its_limit_is_refused() {
        let input = [OPENVPN_USER_AUTH_SEED.as_bytes(), b"", &[b'p'; 200]].join(&0u8);
        // The CA part is empty, so the input stops at the CA before the password.
        assert!(matches!(convert_profile(&input), Some(Err(_))));
        let input = [
            OPENVPN_USER_AUTH_SEED.as_bytes(),
            crate::testing::pki::profile_pki().ca_pem.as_bytes(),
            &[b'p'; 200],
        ]
        .join(&0u8);
        let err = convert_profile(&input).unwrap().unwrap_err().to_string();
        assert!(err.contains("holds more than 127 bytes"), "{err}");
        assert!(!err.contains("ppp"), "{err}");
    }

    #[test]
    fn the_seed_answer_is_accepted_and_resolves() {
        let first = seeds()
            .into_iter()
            .find(|(t, _)| *t == "dns_answer")
            .unwrap()
            .1;
        let name = dns_name();
        let msg = dns::decode_and_validate(&first, DNS_ID, name, RecordType::A).unwrap();
        let outcome =
            dns::classify_and_extract(&msg, name, RecordType::A, &mut vec![name.clone()], &mut 0);
        assert!(matches!(outcome, dns::StepOutcome::Addresses(a) if a.len() == 1));
    }
}
