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

/// A profile file and its key files, from text alone. The input is
/// `profile NUL private-key NUL preshared-key`; a missing key part is a valid key, so
/// the input can reach the checks after key decoding. Key text is trimmed, as when it
/// is read from a file, and must be UTF-8.
pub fn profile_toml(data: &[u8]) {
    let mut parts = data.splitn(3, |&b| b == 0);
    let Some(Ok(text)) = parts.next().map(std::str::from_utf8) else {
        return;
    };
    let Ok(profile) = Profile::from_text(Path::new(PROFILE_DIR), PROFILE_NAME, text) else {
        return;
    };
    #[cfg(feature = "wireguard")]
    {
        let private_key = parts.next().unwrap_or(DEFAULT_PRIVATE_KEY.as_bytes());
        let preshared_key = parts.next().unwrap_or(DEFAULT_PRESHARED_KEY.as_bytes());
        let _ = profile.connect_config_with(|_path, field| {
            let raw = if field == "private_key_file" {
                private_key
            } else {
                preshared_key
            };
            let text = std::str::from_utf8(raw).map_err(|_| {
                crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{field}: stream did not contain valid UTF-8"),
                ))
            })?;
            Ok(zeroize::Zeroizing::new(text.trim().to_owned()))
        });
    }
    #[cfg(not(feature = "wireguard"))]
    let _ = (profile, parts);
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
    out.push((
        "profile_toml",
        b"protocol = \"wireguard\"\n\n[wireguard.peer]\npublic_key = \"SECRETMARKERxyz\"\nmtu = = 1\n"
            .to_vec(),
    ));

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

    #[test]
    fn dns_entry_survives_seeds_and_junk() {
        run("dns_answer", dns_answer);
    }

    #[cfg(feature = "wireguard")]
    #[test]
    fn the_seed_profile_reaches_a_valid_configuration() {
        let text = seed_profile("wireguard", "");
        let profile = Profile::from_text(Path::new(PROFILE_DIR), PROFILE_NAME, &text).unwrap();
        let config = profile
            .connect_config_with(|_, field| {
                Ok(zeroize::Zeroizing::new(if field == "private_key_file" {
                    DEFAULT_PRIVATE_KEY.to_owned()
                } else {
                    DEFAULT_PRESHARED_KEY.to_owned()
                }))
            })
            .unwrap();
        assert!(matches!(config, crate::ConnectConfig::WireGuard(_)));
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
