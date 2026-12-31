//! Handshake tests against an in-test gateway built from this crate's codec, key schedule,
//! verifier test PKI and in-test EAP server. The gateway shares code with the client, so
//! these tests prove internal consistency and the client's decisions; the lab gateway
//! provides the independent interop evidence.

use std::net::SocketAddr;
use std::time::Duration;

use ring::rand::SystemRandom;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::*;
use crate::auth::METHOD_DIGITAL_SIGNATURE;
use vpn_ppp_eap::testing::EapTlsServer;

use crate::cbc_hmac::{ENCR_AES_CBC, Integ};
use crate::config::tests::config;
use crate::eap::test_server::EapServer;
use crate::esp::EspSa;
use crate::keys::{Prf, derive_child_keys, derive_ike_keys, skeyseed};
use crate::proposal::{ENCR_AES_GCM_16, ESN_NONE};
use crate::testing::in_flight::Link;
use crate::testing::{any_ipv4, any_ipv6, hex};
use crate::verifier::tests::{GATEWAY, Leaf, TestCa};
use crate::wire::{Proposal, Transform, payload_type, protocol, transform_type};

mod client_auth;
#[cfg(feature = "l2tp")]
pub(crate) mod l2tp_peer;
#[cfg(feature = "l2tp")]
mod transport_child;
mod transport_review;

pub(crate) const IDENTITY: &str = "user@example.test";
pub(crate) const PASSWORD: &str = "not-a-real-password";
pub(crate) const ASSIGNED: Ipv4Addr = Ipv4Addr::new(10, 209, 0, 2);

/// The IPv6 address a dual-stack gateway assigns.
pub(crate) const ASSIGNED6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xd1, 0, 0, 0, 0, 0, 2);

/// Builds a replacement EAP request from the identifier of the response it answers.
type MakeEap = fn(u8) -> Vec<u8>;

/// The gateway's side of the client's EAP method.
enum EapSide {
    Mschapv2(Box<EapServer>),
    Tls(Box<EapTlsServer>),
}

impl EapSide {
    fn start(&mut self) -> Vec<u8> {
        match self {
            Self::Mschapv2(s) => s.start(),
            Self::Tls(s) => s.start(),
        }
    }

    fn handle(&mut self, response: &[u8]) -> Vec<u8> {
        match self {
            Self::Mschapv2(s) => s.handle(response),
            Self::Tls(s) => s.handle(response),
        }
    }

    fn msk(&self) -> Option<Vec<u8>> {
        match self {
            Self::Mschapv2(s) => s.msk().map(|m| m.to_vec()),
            Self::Tls(s) => s.msk(),
        }
    }
}

/// The gateway's AUTH in the first IKE_AUTH response.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum FirstAuth {
    /// A valid RFC 7427 ECDSA signature.
    #[default]
    Valid,
    /// An ECDSA signature over the wrong octets.
    BadSignature,
    /// No AUTH payload: CERT and EAP only.
    Missing,
    /// A shared-key (method 2) AUTH instead of a signature.
    SharedKey,
}

/// How the gateway sends its first IKE_AUTH response in Encrypted Fragments.
#[derive(Clone, Copy, Default)]
struct Fragmenting {
    /// Plaintext bytes per fragment.
    chunk: usize,
    /// Send the last fragment first.
    reversed: bool,
    /// Send a copy of fragment 1 with one ciphertext byte flipped before the set.
    forged_first: bool,
    /// Leave the last fragment out of the first transmission only.
    drop_last_once: bool,
    /// Fragment without answering FRAGMENTATION_SUPPORTED.
    unannounced: bool,
    /// Fragment every IKE_AUTH response, not only the first.
    every_response: bool,
}

/// How the in-test gateway behaves.
#[derive(Clone, Default)]
pub(crate) struct Behaviour {
    /// Authenticate clients with EAP-TLS over a connection of this server.
    eap_tls: Option<fn() -> rustls::ServerConnection>,
    /// Start with EAP-MSCHAPv2 and switch to EAP-TLS when the client asks for it.
    other_eap_method_first: bool,
    /// Authenticate both sides with this pre-shared key.
    psk: Option<&'static str>,
    /// Name another gateway in the IDr of a pre-shared key exchange.
    psk_other_idr: bool,
    /// Explicitly opt the in-memory responder into the review-only L2TP child.
    transport: Option<transport_review::Reply>,
    /// Record IKE_SA_INIT datagrams with the actual UDP endpoints for NAT-D checks.
    observe_natd: bool,
    /// Answer IKE_SA_INIT with NAT detection notifies: the client address the gateway saw,
    /// then its own address.
    natd: Option<(SocketAddr, SocketAddr)>,
    /// On loopback, answer with NAT detection for the addresses actually seen: no translation.
    pub(crate) natd_untranslated: bool,
    /// Demand a COOKIE before answering.
    cookie: bool,
    /// Answer INVALID_KE_PAYLOAD unless the KE uses this group.
    group: Option<DhGroup>,
    /// Answer every IKE_SA_INIT carrying this group with INVALID_KE_PAYLOAD for this other group.
    ke_ping_pong: Option<(DhGroup, DhGroup)>,
    /// Send a spoofed NO_PROPOSAL_CHOSEN before the first genuine IKE_SA_INIT reply.
    spoof_no_proposal: bool,
    /// Sign the first IKE SA's AUTH with a certificate from another CA.
    forge_first_auth: bool,
    /// Sign the first IKE SA's AUTH with a certificate from the trusted CA that names
    /// another server.
    misname_first_auth: bool,
    /// What the first IKE_AUTH response carries as the gateway's AUTH.
    first_auth: FirstAuth,
    /// Answer the first IKE_AUTH request with this error notify instead (before the
    /// gateway has authenticated).
    first_auth_notify: Option<u16>,
    /// Never answer IKE_AUTH on the first IKE SA, as after a forged IKE_SA_INIT reply.
    silent_first_sa: bool,
    /// Answer only this many IKE_SA_INIT requests, as a gateway that limits half-open SAs.
    init_answers: Option<usize>,
    /// Offer only an IPv6 TSr, which the engine cannot route.
    pub(crate) tsr_ipv6_only: bool,
    /// Replace the gateway's n-th EAP request (0-based) with `f(id)`, where `id` is the
    /// identifier of the EAP response being answered (1 for the first request).
    replace_eap: Option<(usize, MakeEap)>,
    /// Corrupt the MSCHAPv2 authenticator response.
    corrupt_authenticator: bool,
    /// Final response: omit AUTH, send a wrong AUTH, or refuse with this notify.
    final_without_auth: bool,
    final_bad_auth: bool,
    final_notify: Option<u16>,
    /// Drop the gateway's response to the n-th distinct request (1-based), once.
    drop_response: Option<usize>,
    /// Start EAP with Identity (false: straight to the MSCHAPv2 challenge, as strongSwan
    /// does when the EAP identity equals IDi).
    eap_identity_round: bool,
    /// Answer the MSCHAPv2 Response only after this long, ignoring its retransmits
    /// meanwhile, as when a RADIUS backend waits for a push approval.
    pub(crate) hold_verdict: Option<Duration>,
    /// Answer every IKE_SA_INIT with INVALID_KE_PAYLOAD naming this raw group number.
    invalid_ke_raw: Option<u16>,
    /// ... but the first so many as usual.
    invalid_ke_after: usize,
    /// Accept only AES-256-CBC with this integrity (proposal 2 of our offer), as a
    /// FortiGate whose policy has no AES-GCM; refuse other offers with
    /// NO_PROPOSAL_CHOSEN.
    pub(crate) cbc_only: Option<Integ>,
    /// Fragment the first IKE_AUTH response, if the client offered fragmentation.
    fragment: Option<Fragmenting>,
    /// Never answer an INFORMATIONAL request on the first IKE SA, so the client's
    /// liveness check fails and its tunnel is lost.
    pub(crate) silent_liveness_first_sa: bool,
    /// Assign this address instead of [`ASSIGNED`] on every IKE SA after the first.
    pub(crate) later_address: Option<Ipv4Addr>,
    /// Send this `AUTH_LIFETIME`, in seconds, in the final IKE_AUTH response of the first
    /// IKE SA.
    pub(crate) auth_lifetime_first_sa: Option<u32>,
    /// Assign [`ASSIGNED6`], a DNS server and `fd00:d1::/64` beside IPv4.
    pub(crate) dual_stack: bool,
}

struct Sa {
    cipher: Cipher,
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    prf: Prf,
    ni: Vec<u8>,
    nr: Vec<u8>,
    init_request: Vec<u8>,
    init_response: Vec<u8>,
    keys: IkeKeys,
    crypto: IkeSaCrypto,
    eap: EapSide,
    idi: Option<Identification>,
    initial_contact: bool,
    child_spi_i: Option<Vec<u8>>,
    leaf_forged: bool,
    eap_requests: usize,
}

impl Behaviour {
    fn cipher(&self) -> Cipher {
        match self.cbc_only {
            Some(integ) => Cipher::Cbc { key_len: 32, integ },
            None => Cipher::Gcm { key_len: 32 },
        }
    }
}

/// Adds the IPv6 side of [`Behaviour::dual_stack`] to the configuration and selectors.
fn add_ipv6(reply: &mut [Payload]) {
    let selector = |start: Ipv6Addr, end: Ipv6Addr| TrafficSelector {
        start: start.into(),
        end: end.into(),
        ..any_ipv6()
    };
    let net: ipnet::Ipv6Net = "fd00:d1::/64".parse().unwrap();
    let dns: Ipv6Addr = "fd00:d1::1".parse().unwrap();
    for payload in reply {
        match payload {
            Payload::Cp(c) => c.attributes.extend([
                (cfg::INTERNAL_IP6_ADDRESS, with_prefix(ASSIGNED6, 64)),
                (cfg::INTERNAL_IP6_DNS, dns.octets().to_vec()),
                (cfg::INTERNAL_IP6_SUBNET, with_prefix(net.network(), 64)),
            ]),
            Payload::TsI(ts) => ts.push(selector(ASSIGNED6, ASSIGNED6)),
            Payload::TsR(ts) => ts.push(selector(net.network(), net.broadcast())),
            _ => {}
        }
    }
}

/// An IPv6 address and prefix length as the configuration payload carries them.
fn with_prefix(address: Ipv6Addr, len: u8) -> Vec<u8> {
    [&address.octets()[..], &[len]].concat()
}

/// The proposal number our offer gives `cipher`.
fn proposal_number(cipher: Cipher) -> u8 {
    match cipher {
        Cipher::Gcm { .. } => 1,
        Cipher::Cbc { .. } => 2,
    }
}

/// The encryption (and integrity) transforms of a reply choosing `cipher`.
fn cipher_transforms(cipher: Cipher) -> Vec<Transform> {
    match cipher {
        Cipher::Gcm { .. } => vec![Transform {
            kind: transform_type::ENCR,
            id: ENCR_AES_GCM_16,
            key_len: Some(256),
        }],
        Cipher::Cbc { integ, .. } => vec![
            Transform {
                kind: transform_type::ENCR,
                id: ENCR_AES_CBC,
                key_len: Some(256),
            },
            Transform {
                kind: transform_type::INTEG,
                id: integ.transform_id(),
                key_len: None,
            },
        ],
    }
}

pub(crate) struct Gateway {
    b: Behaviour,
    leaf: Leaf,
    forger: Leaf,
    /// Same CA as `leaf`, issued for another server name.
    misnamed: Leaf,
    rng: SystemRandom,
    sa: Option<Sa>,
    pub(crate) init_count: usize,
    observed_inits: Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
    pub(crate) distinct_requests: usize,
    last: Option<(Vec<u8>, Vec<Vec<u8>>)>,
    dropped: bool,
    /// EAP payloads received before the gateway's AUTH would have verified.
    eap_seen_unauthenticated: usize,
    pub(crate) established: bool,
    /// INFORMATIONAL DELETEs received for an IKE SA.
    pub(crate) deletes: usize,
    /// CREATE_CHILD_SA requests received, which this gateway does not answer.
    pub(crate) create_child_requests: usize,
    /// The gateway's side of the child SA, once established; it echoes ESP packets.
    esp: Option<EspSa>,
    /// The IV of every SK message the client sent, in order.
    pub(crate) client_ivs: Vec<[u8; 8]>,
    /// Distinct MSCHAPv2 Responses received.
    pub(crate) verdict_requests: usize,
    /// A hold the server loop must apply to the responses just produced.
    hold: Option<Duration>,
    /// Until then, retransmits of the held request are ignored.
    holding_until: Option<Instant>,
    /// The client offered FRAGMENTATION_SUPPORTED in its last IKE_SA_INIT.
    client_fragmentation: bool,
    /// Encrypted Fragments of the response being built, sent in place of it.
    pending_fragments: Vec<Vec<u8>>,
    /// Fragments sent in all, forged ones and retransmissions included.
    pub(crate) fragments_sent: usize,
    fragment_dropped: bool,
}

impl Gateway {
    pub(crate) fn new(b: Behaviour, ca: &TestCa) -> Self {
        let other = TestCa::new("forger");
        Self {
            b,
            leaf: ca.gateway(),
            forger: other.gateway(),
            misnamed: ca.server_named("other.example"),
            rng: SystemRandom::new(),
            sa: None,
            init_count: 0,
            observed_inits: Vec::new(),
            create_child_requests: 0,
            distinct_requests: 0,
            last: None,
            dropped: false,
            eap_seen_unauthenticated: 0,
            established: false,
            deletes: 0,
            esp: None,
            client_ivs: Vec::new(),
            verdict_requests: 0,
            hold: None,
            holding_until: None,
            client_fragmentation: false,
            pending_fragments: Vec::new(),
            fragments_sent: 0,
            fragment_dropped: false,
        }
    }

    /// Responses to one request (normally one; a spoof adds an earlier one).
    fn handle(&mut self, msg: &[u8]) -> Vec<Vec<u8>> {
        if let Some((req, resp)) = &self.last
            && req == msg
        {
            if self.holding_until.is_some_and(|t| Instant::now() < t) {
                return Vec::new();
            }
            let resp = resp.clone();
            self.fragments_sent += Self::count_fragments(&resp);
            return resp;
        }
        self.distinct_requests += 1;
        let mut resp = self.respond(msg);
        self.last = Some((msg.to_vec(), resp.clone()));
        if self.b.drop_response == Some(self.distinct_requests) && !self.dropped {
            self.dropped = true;
            return Vec::new();
        }
        if self.b.fragment.is_some_and(|f| f.drop_last_once)
            && Self::count_fragments(&resp) > 1
            && !self.fragment_dropped
        {
            self.fragment_dropped = true;
            resp.pop();
        }
        self.fragments_sent += Self::count_fragments(&resp);
        resp
    }

    fn count_fragments(resp: &[Vec<u8>]) -> usize {
        resp.iter()
            .filter(|m| m.get(16) == Some(&payload_type::SKF))
            .count()
    }

    fn respond(&mut self, msg: &[u8]) -> Vec<Vec<u8>> {
        let (h, payloads) = match Header::decode(msg) {
            Ok((h, _)) if h.exchange == exchange::IKE_SA_INIT => {
                (h, wire::decode_message(msg).unwrap().1)
            }
            Ok((h, _)) => (h, Vec::new()),
            Err(_) => return Vec::new(),
        };
        if h.exchange == exchange::IKE_SA_INIT {
            if self.b.init_answers == Some(self.init_count) {
                return Vec::new();
            }
            self.init(&h, &payloads, msg)
        } else {
            let mut out: Vec<Vec<u8>> = self.auth(&h, msg).into_iter().collect();
            out.append(&mut self.pending_fragments);
            out
        }
    }

    fn plain(h: &Header, spi_r: [u8; 8], payloads: &[Payload]) -> Vec<u8> {
        let header = Header {
            spi_i: h.spi_i,
            spi_r,
            exchange: h.exchange,
            flags: flags::RESPONSE,
            message_id: h.message_id,
        };
        wire::encode_message(&header, payloads)
    }

    fn init(&mut self, h: &Header, payloads: &[Payload], raw: &[u8]) -> Vec<Vec<u8>> {
        let notify_of = |kind| {
            payloads.iter().find_map(|p| match p {
                Payload::Notify(n) if n.kind == kind => Some(n.data.clone()),
                _ => None,
            })
        };
        let (group, ke) = payloads
            .iter()
            .find_map(|p| {
                if let Payload::Ke { group, data } = p {
                    Some((*group, data.clone()))
                } else {
                    None
                }
            })
            .unwrap();
        let ni = payloads
            .iter()
            .find_map(|p| {
                if let Payload::Nonce(n) = p {
                    Some(n.clone())
                } else {
                    None
                }
            })
            .unwrap();
        let group = DhGroup::from_id(group).unwrap();
        let offered_cbc = payloads.iter().any(|p| {
            matches!(p, Payload::Sa(props) if props.iter().any(|pr| {
                pr.number == 2 && pr.transforms.iter().any(|t| t.id == ENCR_AES_CBC && t.kind == transform_type::ENCR)
            }))
        });
        if self.b.cbc_only.is_some() && !offered_cbc {
            return vec![Self::plain(
                h,
                [0; 8],
                &[Payload::Notify(Notify::new(
                    notify::NO_PROPOSAL_CHOSEN,
                    vec![],
                ))],
            )];
        }
        if self.b.cookie
            && notify_of(notify::COOKIE).as_deref() != Some(b"cookie-0123456789".as_slice())
        {
            return vec![Self::plain(
                h,
                [0; 8],
                &[Payload::Notify(Notify::new(
                    notify::COOKIE,
                    b"cookie-0123456789".to_vec(),
                ))],
            )];
        }
        if let Some(raw) = self.b.invalid_ke_raw
            && self.init_count >= self.b.invalid_ke_after
        {
            return vec![Self::plain(
                h,
                [0; 8],
                &[Payload::Notify(Notify::new(
                    notify::INVALID_KE_PAYLOAD,
                    raw.to_be_bytes().to_vec(),
                ))],
            )];
        }
        if let Some((from, to)) = self.b.ke_ping_pong {
            let wanted = if group == from { to } else { from };
            return vec![Self::plain(
                h,
                [0; 8],
                &[Payload::Notify(Notify::new(
                    notify::INVALID_KE_PAYLOAD,
                    wanted.id().to_be_bytes().to_vec(),
                ))],
            )];
        }
        if let Some(want) = self.b.group
            && want != group
        {
            return vec![Self::plain(
                h,
                [0; 8],
                &[Payload::Notify(Notify::new(
                    notify::INVALID_KE_PAYLOAD,
                    want.id().to_be_bytes().to_vec(),
                ))],
            )];
        }
        self.init_count += 1;
        self.client_fragmentation = notify_of(notify::FRAGMENTATION_SUPPORTED).is_some();
        let prf = Prf::HmacSha256;
        let share = KeyShare::generate(group, &self.rng).unwrap();
        let public = share.public_value().to_vec();
        let shared = share.agree(&ke).unwrap();
        let nr = random::<32>(&self.rng).unwrap().to_vec();
        let spi_r = random::<8>(&self.rng).unwrap();
        let cipher = self.b.cipher();
        let mut transforms = cipher_transforms(cipher);
        transforms.extend([
            Transform {
                kind: transform_type::PRF,
                id: prf.transform_id(),
                key_len: None,
            },
            Transform {
                kind: transform_type::KE,
                id: group.id(),
                key_len: None,
            },
        ]);
        let sa = Proposal {
            number: proposal_number(cipher),
            protocol: protocol::IKE,
            spi: vec![],
            transforms,
        };
        let mut reply = vec![
            Payload::Sa(vec![sa]),
            Payload::Ke {
                group: group.id(),
                data: public,
            },
            Payload::Nonce(nr.clone()),
        ];
        if self.client_fragmentation && self.b.fragment.is_some_and(|f| !f.unannounced) {
            reply.push(Payload::Notify(Notify::new(
                notify::FRAGMENTATION_SUPPORTED,
                vec![],
            )));
        }
        if let Some((client, gateway)) = self.b.natd {
            reply.extend([
                Payload::Notify(Notify::new(
                    notify::NAT_DETECTION_SOURCE_IP,
                    nat_hash(&h.spi_i, &spi_r, gateway),
                )),
                Payload::Notify(Notify::new(
                    notify::NAT_DETECTION_DESTINATION_IP,
                    nat_hash(&h.spi_i, &spi_r, client),
                )),
            ]);
        }
        let response = Self::plain(h, spi_r, &reply);
        let seed = skeyseed(prf, &ni, &nr, &shared);
        let keys = derive_ike_keys(prf, cipher, &seed, &ni, &nr, &h.spi_i, &spi_r).unwrap();
        let crypto = IkeSaCrypto::for_cipher(
            cipher,
            (&keys.sk_er, &keys.sk_ar),
            (&keys.sk_ei, &keys.sk_ai),
        )
        .unwrap();
        let mut eap = EapServer::new(IDENTITY, PASSWORD, !self.b.eap_identity_round);
        if self.b.corrupt_authenticator {
            eap = eap.corrupt_authenticator();
        }
        let eap = match self.b.eap_tls {
            Some(connection) => {
                let mut server = EapTlsServer::new(connection());
                server.other_method_first = self.b.other_eap_method_first;
                EapSide::Tls(Box::new(server))
            }
            None => EapSide::Mschapv2(Box::new(eap)),
        };
        self.sa = Some(Sa {
            cipher,
            spi_i: h.spi_i,
            spi_r,
            prf,
            ni,
            nr,
            init_request: raw.to_vec(),
            init_response: response.clone(),
            keys,
            crypto,
            eap,
            idi: None,
            initial_contact: false,
            child_spi_i: None,
            leaf_forged: (self.b.forge_first_auth || self.b.misname_first_auth)
                && self.init_count == 1,
            eap_requests: 0,
        });
        let mut out = Vec::new();
        if self.b.spoof_no_proposal && self.init_count == 1 {
            out.push(Self::plain(
                h,
                [0; 8],
                &[Payload::Notify(Notify::new(
                    notify::NO_PROPOSAL_CHOSEN,
                    vec![],
                ))],
            ));
        }
        out.push(response);
        out
    }

    /// The gateway's next EAP request, or the behaviour's replacement for it.
    fn eap_request(b: &Behaviour, sa: &mut Sa, id: u8, genuine: Vec<u8>) -> Vec<u8> {
        let n = sa.eap_requests;
        sa.eap_requests += 1;
        match b.replace_eap {
            Some((at, make)) if at == n => make(id),
            _ => genuine,
        }
    }

    fn auth(&mut self, h: &Header, raw: &[u8]) -> Option<Vec<u8>> {
        let sa = self.sa.as_mut()?;
        if h.spi_i != sa.spi_i || h.spi_r != sa.spi_r {
            return None;
        }
        if self.b.silent_first_sa && self.init_count == 1 {
            return None;
        }
        // SK payload IV: after the IKE header (28) and the SK generic header (4).
        if let Some(iv) = raw.get(32..40) {
            self.client_ivs.push(iv.try_into().unwrap());
        }
        let (_, payloads) = sa.crypto.open(raw).ok()?;
        let mschap_response = payloads.iter().any(
            |p| matches!(p, Payload::Eap(e) if e.len() > 5 && e[0] == 2 && e[4] == 26 && e[5] == 2),
        );
        if mschap_response {
            self.verdict_requests += 1;
            if let Some(d) = self.b.hold_verdict {
                self.hold = Some(d);
                self.holding_until = Some(Instant::now() + d);
            }
        }
        if h.exchange == exchange::INFORMATIONAL {
            if self.b.silent_liveness_first_sa && self.init_count == 1 {
                return None;
            }
            if payloads.iter().any(|p| matches!(p, Payload::Delete(_))) {
                self.deletes += 1;
            }
            let header = Header {
                spi_i: sa.spi_i,
                spi_r: sa.spi_r,
                exchange: exchange::INFORMATIONAL,
                flags: flags::RESPONSE,
                message_id: h.message_id,
            };
            return Some(sa.crypto.seal(&header, &[]).unwrap());
        }
        if h.exchange == exchange::CREATE_CHILD_SA {
            self.create_child_requests += 1;
            return None;
        }
        if let Some(kind) = self.b.first_auth_notify
            && payloads.iter().any(|p| matches!(p, Payload::IdI(_)))
        {
            let header = Header {
                spi_i: sa.spi_i,
                spi_r: sa.spi_r,
                exchange: exchange::IKE_AUTH,
                flags: flags::RESPONSE,
                message_id: h.message_id,
            };
            return Some(
                sa.crypto
                    .seal(&header, &[Payload::Notify(Notify::new(kind, vec![]))])
                    .unwrap(),
            );
        }
        sa.initial_contact |= payloads
            .iter()
            .any(|p| matches!(p, Payload::Notify(n) if n.kind == notify::INITIAL_CONTACT));
        if self.b.psk.is_some() {
            sa.idi = payloads.iter().find_map(|p| match p {
                Payload::IdI(id) => Some(id.clone()),
                _ => None,
            });
            sa.child_spi_i = payloads.iter().find_map(|p| match p {
                Payload::Sa(props) => Some(props[0].spi.clone()),
                _ => None,
            });
        }
        let reply: Vec<Payload> = if let Some(Payload::IdI(idi)) = payloads
            .iter()
            .find(|p| self.b.psk.is_none() && matches!(p, Payload::IdI(_)))
        {
            // First IKE_AUTH: identities, CERT, AUTH and the first EAP request.
            sa.idi = Some(idi.clone());
            sa.child_spi_i = payloads.iter().find_map(|p| match p {
                Payload::Sa(props) => Some(props[0].spi.clone()),
                _ => None,
            });
            let idr = GatewayId::parse(GATEWAY).unwrap().idr();
            let octets_message = if self.b.first_auth == FirstAuth::BadSignature {
                &sa.init_request
            } else {
                &sa.init_response
            };
            let octets = auth::signed_octets(sa.prf, octets_message, &sa.ni, &sa.keys.sk_pr, &idr);
            let leaf = if sa.leaf_forged && self.b.misname_first_auth {
                &self.misnamed
            } else if sa.leaf_forged {
                &self.forger
            } else {
                &self.leaf
            };
            let first_eap = sa.eap.start();
            let first_eap = Self::eap_request(&self.b, sa, 1, first_eap);
            let mut reply = vec![
                Payload::IdR(idr),
                Payload::Cert {
                    encoding: CERT_X509_SIGNATURE,
                    data: leaf.der.clone(),
                },
            ];
            match self.b.first_auth {
                FirstAuth::Valid | FirstAuth::BadSignature => reply.push(Payload::Auth {
                    method: METHOD_DIGITAL_SIGNATURE,
                    data: leaf.auth_p256(&octets),
                }),
                FirstAuth::SharedKey => reply.push(Payload::Auth {
                    method: METHOD_SHARED_KEY,
                    data: vec![0; 32],
                }),
                FirstAuth::Missing => {}
            }
            reply.push(Payload::Eap(first_eap));
            reply
        } else if let Some(Payload::Eap(resp)) =
            payloads.iter().find(|p| matches!(p, Payload::Eap(_)))
        {
            if sa.leaf_forged || self.b.first_auth != FirstAuth::Valid {
                self.eap_seen_unauthenticated += 1;
            }
            let next = sa.eap.handle(resp);
            let id = resp.get(1).copied().unwrap_or(0);
            vec![Payload::Eap(Self::eap_request(&self.b, sa, id, next))]
        } else if let Some(Payload::Auth { data, .. }) =
            payloads.iter().find(|p| matches!(p, Payload::Auth { .. }))
        {
            let msk = match self.b.psk {
                Some(psk) => psk.as_bytes().to_vec(),
                None => sa.eap.msk().expect("EAP finished before AUTH"),
            };
            let idi = sa.idi.clone().unwrap();
            let expected = auth::shared_key_auth(
                sa.prf,
                &msk,
                &auth::signed_octets(sa.prf, &sa.init_request, &sa.nr, &sa.keys.sk_pi, &idi),
            );
            if !auth::auth_matches(&expected, data) {
                vec![Payload::Notify(Notify::new(
                    notify::AUTHENTICATION_FAILED,
                    vec![],
                ))]
            } else if let Some(kind) = self.b.final_notify {
                vec![Payload::Notify(Notify::new(kind, vec![]))]
            } else {
                let name = if self.b.psk_other_idr {
                    "other.example"
                } else {
                    GATEWAY
                };
                let idr = GatewayId::parse(name).unwrap().idr();
                let mut ours = auth::shared_key_auth(
                    sa.prf,
                    &msk,
                    &auth::signed_octets(sa.prf, &sa.init_response, &sa.ni, &sa.keys.sk_pr, &idr),
                )
                .to_vec();
                if self.b.final_bad_auth {
                    ours[0] ^= 1;
                }
                let assigned = match self.b.later_address {
                    Some(later) if self.init_count > 1 => later,
                    _ => ASSIGNED,
                };
                let host = |a: Ipv4Addr| TrafficSelector {
                    ip_protocol: 0,
                    start_port: 0,
                    end_port: 65535,
                    start: IpAddr::V4(a),
                    end: IpAddr::V4(a),
                };
                let mut reply = Vec::new();
                if self.b.psk.is_some() {
                    reply.push(Payload::IdR(idr));
                }
                if let Some(secs) = self.b.auth_lifetime_first_sa
                    && self.init_count == 1
                {
                    reply.push(Payload::Notify(Notify::new(
                        notify::AUTH_LIFETIME,
                        secs.to_be_bytes().to_vec(),
                    )));
                }
                if !self.b.final_without_auth {
                    reply.push(Payload::Auth {
                        method: METHOD_SHARED_KEY,
                        data: ours,
                    });
                }
                let first_child = reply.len();
                reply.extend([
                    Payload::Cp(Configuration {
                        cfg_type: cfg::REPLY,
                        attributes: vec![
                            (cfg::INTERNAL_IP4_ADDRESS, assigned.octets().to_vec()),
                            (cfg::INTERNAL_IP4_DNS, vec![10, 209, 0, 1]),
                        ],
                    }),
                    Payload::Sa(vec![Proposal {
                        number: proposal_number(sa.cipher),
                        protocol: protocol::ESP,
                        spi: vec![0xc1, 0xc2, 0xc3, 0xc4],
                        transforms: cipher_transforms(sa.cipher)
                            .into_iter()
                            .chain([Transform {
                                kind: transform_type::ESN,
                                id: ESN_NONE,
                                key_len: None,
                            }])
                            .collect(),
                    }]),
                    Payload::TsI(vec![host(assigned)]),
                    Payload::TsR(vec![if self.b.tsr_ipv6_only {
                        TrafficSelector {
                            ip_protocol: 0,
                            start_port: 0,
                            end_port: 65535,
                            start: "fd00::1".parse().unwrap(),
                            end: "fd00::1".parse().unwrap(),
                        }
                    } else {
                        host(Ipv4Addr::new(10, 209, 0, 1))
                    }]),
                ]);
                if self.b.dual_stack {
                    add_ipv6(&mut reply[first_child..]);
                }
                if let Some(profile) = self.b.transport {
                    profile.select(&mut reply);
                }
                self.established = true;
                let keys =
                    derive_child_keys(sa.prf, sa.cipher, &sa.keys.sk_d, None, &sa.ni, &sa.nr)
                        .unwrap();
                let client_spi: [u8; 4] = sa.child_spi_i.as_deref().unwrap().try_into().unwrap();
                // The gateway answered IKE_AUTH: it seals with the responder keys.
                self.esp = Some(
                    EspSa::new(&ChildSa {
                        inbound_spi: [0xc1, 0xc2, 0xc3, 0xc4],
                        outbound_spi: client_spi,
                        cipher: sa.cipher,
                        keys,
                        role: Role::Responder,
                    })
                    .unwrap(),
                );
                reply
            }
        } else {
            return None;
        };
        let header = Header {
            spi_i: sa.spi_i,
            spi_r: sa.spi_r,
            exchange: exchange::IKE_AUTH,
            flags: flags::RESPONSE,
            message_id: h.message_id,
        };
        if let Some(f) = self.b.fragment
            && (h.message_id == 1 || f.every_response)
            && (self.client_fragmentation || f.unannounced)
        {
            let mut fragments = sa.crypto.seal_fragments(&header, &reply, f.chunk).unwrap();
            if f.reversed {
                fragments.reverse();
            }
            if f.forged_first {
                let mut forged = fragments[0].clone();
                *forged.last_mut().unwrap() ^= 1;
                fragments.insert(0, forged);
            }
            self.pending_fragments = fragments;
            return None;
        }
        Some(sa.crypto.seal(&header, &reply).unwrap())
    }
}

impl Gateway {
    /// Echoes an inner packet back with source and destination swapped.
    fn esp_echo(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let esp = self.esp.as_mut()?;
        let crate::esp::EspInbound::Packet(mut p) =
            esp.open(datagram, std::time::Instant::now()).ok()?
        else {
            return None;
        };
        // The source address, then the destination, by the packet's version.
        let addresses = if p[0] >> 4 == 6 { 8..40 } else { 12..20 };
        let half = addresses.len() / 2;
        p[addresses].rotate_left(half);
        let mut out = Vec::new();
        esp.seal(&p, &mut out).ok()?;
        Some(out)
    }
}

/// What the scripted gateway does with the datagrams that are not IKE.
pub(crate) trait DataPeer: Send + 'static {
    /// Called after each IKE message the gateway handled.
    fn after_ike(&mut self, _gw: &mut Gateway) {}

    /// Whether to drop this datagram unread; `ike_sa_init` tells a new IKE_SA_INIT.
    fn drops(&mut self, _ike_sa_init: bool) -> bool {
        false
    }

    /// The answer to a non-IKE datagram, if any.
    fn on_datagram(&mut self, gw: &mut Gateway, datagram: &[u8]) -> Option<Vec<u8>>;

    /// The next datagram the peer sends of its own accord.
    fn outbound(&mut self) -> impl std::future::Future<Output = Vec<u8>> + Send {
        std::future::pending()
    }
}

/// The tunnel-mode default: ESP packets are echoed once the child SA exists.
struct Echo;

impl DataPeer for Echo {
    fn on_datagram(&mut self, gw: &mut Gateway, datagram: &[u8]) -> Option<Vec<u8>> {
        gw.esp_echo(datagram)
    }
}

/// Runs the gateway on a loopback socket; returns its address and a handle that yields
/// the gateway after the test. ESP packets are echoed once the child SA exists.
pub(crate) async fn serve(
    gw: Gateway,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<Gateway>,
    tokio::sync::oneshot::Sender<()>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    serve_with(gw, socket, Echo)
}

/// [`serve`] on `socket`, with `peer` handling the datagrams that are not IKE.
pub(crate) fn serve_with(
    mut gw: Gateway,
    socket: UdpSocket,
    mut peer: impl DataPeer,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<Gateway>,
    tokio::sync::oneshot::Sender<()>,
) {
    let socket = std::sync::Arc::new(socket);
    let addr = socket.local_addr().unwrap();
    let (stop_tx, mut stop) = tokio::sync::oneshot::channel::<()>();
    // Virtual time stands still while a datagram between the client and the gateway is in
    // flight, so loopback delivery time never fires the client's timers.
    let link = Link::install();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        let mut stopping = false;
        // Where the client's datagrams last came from, for what the peer sends unasked.
        let mut client = None;
        loop {
            // After the stop the gateway keeps answering until the socket has been quiet
            // for `QUIET` of real time, so a client's last DELETE, sent just before, is
            // counted however slowly loopback delivers it. The paused clock cannot run
            // ahead meanwhile: a blocking task holds it.
            let quiet = async {
                if stopping {
                    let _ = tokio::task::spawn_blocking(|| std::thread::sleep(QUIET)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                biased;
                r = socket.recv_from(&mut buf) => {
                    let (n, from) = match r {
                        Ok(got) => got,
                        // A client socket that has since closed: no datagram.
                        Err(e) if crate::testing::client_closed(&e) => continue,
                        Err(e) => panic!("scripted gateway receive: {e}"),
                    };
                    link.gateway_read();
                    let ike_sa_init = n >= 4
                        && buf[..4] == [0; 4]
                        && buf[4..n].get(18) == Some(&exchange::IKE_SA_INIT);
                    if peer.drops(ike_sa_init) {
                        continue;
                    }
                    client = Some(from);
                    if n < 4 || buf[..4] != [0; 4] {
                        if let Some(echo) = peer.on_datagram(&mut gw, &buf[..n]) {
                            send_to(&socket, &link, &echo, from).await;
                        }
                        continue;
                    }
                    if gw.b.natd_untranslated && buf[4..n].get(18) == Some(&exchange::IKE_SA_INIT) {
                        gw.b.natd = Some((from, addr));
                    }
                    if gw.b.observe_natd && buf[4..n].get(18) == Some(&exchange::IKE_SA_INIT) {
                        gw.observed_inits.push((from, addr, buf[4..n].to_vec()));
                    }
                    let datagrams: Vec<Vec<u8>> = gw
                        .handle(&buf[4..n])
                        .into_iter()
                        .map(|resp| [&[0u8; 4][..], &resp].concat())
                        .collect();
                    peer.after_ike(&mut gw);
                    match gw.hold.take() {
                        Some(delay) => {
                            let socket = std::sync::Arc::clone(&socket);
                            let link = link.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(delay).await;
                                for d in datagrams {
                                    send_to(&socket, &link, &d, from).await;
                                }
                            });
                        }
                        None => {
                            for d in datagrams {
                                send_to(&socket, &link, &d, from).await;
                            }
                        }
                    }
                }
                out = peer.outbound(), if client.is_some() => {
                    if let Some(to) = client {
                        send_to(&socket, &link, &out, to).await;
                    }
                }
                _ = &mut stop, if !stopping => stopping = true,
                _ = quiet => {
                    link.close();
                    return gw;
                }
            }
        }
    });
    (addr, task, stop_tx)
}

/// Sends one gateway datagram and reports it to `link`.
async fn send_to(socket: &UdpSocket, link: &Link, datagram: &[u8], to: SocketAddr) {
    if socket.send_to(datagram, to).await.is_ok() {
        link.gateway_sent();
    }
}

/// Real time the scripted gateway waits for late datagrams once it is told to stop.
const QUIET: std::time::Duration = std::time::Duration::from_millis(250);

struct Outcome {
    result: Result<IkeSa, VpnError>,
    gateway: Gateway,
    elapsed: Duration,
}

async fn run_with(b: Behaviour, password: &str) -> Outcome {
    run_as(b, |cfg| {
        cfg.eap_password = Some(crate::config::EapPassword::new(password.into()));
    })
    .await
}

/// Runs the handshake as [`IDENTITY`] with the client authentication `client` configures.
async fn run_as(b: Behaviour, client: impl FnOnce(&mut IpsecConfig)) -> Outcome {
    let ca = TestCa::new("test ca");
    let gw = Gateway::new(b, &ca);
    let (addr, task, stop) = serve(gw).await;
    let mut cfg = config(addr, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    cfg.eap_identity = IDENTITY.into();
    client(&mut cfg);
    // The default 15 s connect timeout minus the engine's margin.
    let start = Instant::now();
    let ex = Exchanger::connect(
        addr,
        vpn_core::ConnectDeadline::new(Duration::from_secs(14), Duration::ZERO),
    )
    .await
    .unwrap();
    let result = establish(&cfg, &ex, addr, UnixTime::now).await;
    let elapsed = Instant::now() - start;
    stop.send(()).unwrap();
    Outcome {
        result,
        gateway: task.await.unwrap(),
        elapsed,
    }
}

async fn run(b: Behaviour) -> Outcome {
    run_with(b, PASSWORD).await
}

fn rejected_with(o: &Outcome, needle: &str) {
    match &o.result {
        Err(VpnError::Rejected(why)) => assert!(
            why.contains(needle),
            "rejected for {why:?}, expected {needle:?}"
        ),
        Err(e) => panic!("expected Rejected({needle}), got {e:?}"),
        Ok(_) => panic!("expected Rejected({needle}), connected"),
    }
}

/// After every attempt failed before the gateway authenticated, the error is retryable
/// for the session, so a forged refusal cannot end it, and it keeps the last reason.
fn unproven_in_every_try(o: &Outcome, needle: &str) {
    match &o.result {
        Err(VpnError::AuthenticationFailed(why)) => assert!(
            why.contains(needle) && why.contains("before the gateway authenticated"),
            "failed for {why:?}, expected {needle:?}"
        ),
        Err(e) => panic!("expected AuthenticationFailed({needle}), got {e:?}"),
        Ok(_) => panic!("expected AuthenticationFailed({needle}), connected"),
    }
}

#[tokio::test(start_paused = true)]
async fn connects_and_hands_over_the_sa() {
    for identity_round in [false, true] {
        let o = run(Behaviour {
            eap_identity_round: identity_round,
            ..Default::default()
        })
        .await;
        let sa = o.result.unwrap();
        assert!(o.gateway.established);
        assert_eq!(sa.tunnel.address, ASSIGNED);
        assert_eq!(
            sa.tunnel.dns,
            vec![IpAddr::V4(Ipv4Addr::new(10, 209, 0, 1))]
        );
        assert_eq!(sa.tunnel.routes.len(), 1);
        assert_eq!(sa.child.outbound_spi, [0xc1, 0xc2, 0xc3, 0xc4]);
        assert_eq!(
            o.gateway.sa.as_ref().unwrap().child_spi_i.as_deref(),
            Some(sa.child.inbound_spi.as_slice())
        );
        assert_eq!(sa.child.cipher, Cipher::Gcm { key_len: 32 });
        assert_eq!(sa.child.keys.encr_i.len(), 36);
        assert_eq!(sa.child.role, Role::Initiator);
        // What a later rekey needs: the negotiated suite, the offer and our role.
        assert_eq!(
            sa.suite,
            IkeSuite {
                cipher: Cipher::Gcm { key_len: 32 },
                prf: Prf::HmacSha256,
                group: DhGroup::Ecp256
            }
        );
        assert!(sa.original_initiator);
        assert_eq!(sa.auth_lifetime, None);
        // Our narrowed selectors, which a CHILD SA rekey we start proposes again.
        assert_eq!(sa.tunnel.local_selectors.len(), 1);
        assert_eq!(sa.tunnel.local_selectors[0].start, IpAddr::V4(ASSIGNED));
        // IKE_AUTH requests: identities, [EAP Identity], MSCHAPv2 response, Success
        // acknowledgement, AUTH. The IV counter moved with the SA.
        assert_eq!(sa.next_request_id, if identity_round { 6 } else { 5 });
        assert!(
            format!("{:?}", sa.crypto).contains(&format!("next_iv: {}", sa.next_request_id - 1))
        );
    }
}

/// RFC 4478: the gateway's `AUTH_LIFETIME` in the final IKE_AUTH response reaches the
/// IKE SA; a malformed one is ignored.
#[tokio::test(start_paused = true)]
async fn the_gateway_authentication_lifetime_is_handed_over() {
    let o = run(Behaviour {
        auth_lifetime_first_sa: Some(7200),
        ..Default::default()
    })
    .await;
    assert_eq!(
        o.result.unwrap().auth_lifetime,
        Some(Duration::from_secs(7200))
    );
    assert_eq!(parse_auth_lifetime(&[0, 0, 1]), None);
    assert_eq!(parse_auth_lifetime(&[0, 0, 0, 1, 0]), None);
    assert_eq!(parse_auth_lifetime(&[0, 0, 0, 0]), Some(Duration::ZERO));
}

#[tokio::test(start_paused = true)]
async fn cookie_and_invalid_ke_then_auth_covers_the_final_request() {
    let o = run(Behaviour {
        cookie: true,
        group: Some(DhGroup::Ecp384),
        ..Default::default()
    })
    .await;
    // The gateway checked our AUTH over the request it finally answered.
    assert!(o.result.is_ok(), "{:?}", o.result.err());
    assert!(o.gateway.established);
}

/// On a path with no address translation, only the source NAT-D must mismatch.
/// Check the initial request and both rebuilt requests at the receiving socket,
/// not just the encoder's internal state. This does not prove a particular
/// gateway accepts the request; the separate client-natt case tests that.
#[tokio::test(start_paused = true)]
async fn client_requests_udp_encapsulation_across_init_retries() {
    let o = run(Behaviour {
        observe_natd: true,
        cookie: true,
        group: Some(DhGroup::Ecp384),
        ..Default::default()
    })
    .await;
    assert!(o.result.is_ok(), "{:?}", o.result.err());
    assert!(o.gateway.established);
    assert_eq!(o.gateway.observed_inits.len(), 3);
    let mut first_source = None;
    for (from, to, request) in o.gateway.observed_inits {
        let (header, payloads) = wire::decode_message(&request).unwrap();
        assert_eq!(header.spi_r, [0; 8]);
        let expected = |addr: SocketAddr| {
            let IpAddr::V4(ip) = addr.ip() else {
                panic!("the scripted peer is on IPv4 loopback");
            };
            let mut bytes = request[..16].to_vec(); // SPIi | SPIr, already in wire order
            bytes.extend(ip.octets());
            bytes.extend(addr.port().to_be_bytes());
            digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &bytes)
        };
        let only = |kind| {
            let mut entries = payloads.iter().filter_map(|p| match p {
                Payload::Notify(n) if n.kind == kind => Some(n),
                _ => None,
            });
            let n = entries.next().expect("missing NAT detection notify");
            assert!(entries.next().is_none(), "duplicate NAT detection notify");
            assert_eq!(n.protocol, 0);
            assert!(n.spi.is_empty());
            assert_eq!(n.data.len(), 20);
            n.data.as_slice()
        };
        let src = only(notify::NAT_DETECTION_SOURCE_IP);
        assert_ne!(src, expected(from).as_ref());
        assert_eq!(
            src,
            first_source.get_or_insert_with(|| src.to_vec()).as_slice()
        );
        let dst = only(notify::NAT_DETECTION_DESTINATION_IP);
        assert_eq!(dst, expected(to).as_ref());
    }
}

#[tokio::test(start_paused = true)]
async fn a_second_invalid_ke_is_refused() {
    let o = run(Behaviour {
        ke_ping_pong: Some((DhGroup::Ecp256, DhGroup::Ecp384)),
        ..Default::default()
    })
    .await;
    assert!(
        matches!(o.result, Err(VpnError::Timeout { .. })),
        "{:?}",
        o.result.err()
    );
    assert!(o.elapsed <= Duration::from_secs(14));
}

#[tokio::test(start_paused = true)]
async fn spoofed_refusal_does_not_stop_the_genuine_reply() {
    let o = run(Behaviour {
        spoof_no_proposal: true,
        ..Default::default()
    })
    .await;
    assert!(o.result.is_ok(), "{:?}", o.result.err());
}

/// A validly signed AUTH from a certificate the trusted CA issued for another server
/// fails at the identity check, before any EAP response leaves.
#[tokio::test(start_paused = true)]
async fn a_same_ca_certificate_for_another_server_gets_no_eap_response() {
    let o = run(Behaviour {
        misname_first_auth: true,
        ..Default::default()
    })
    .await;
    assert!(o.result.is_ok(), "{:?}", o.result.err());
    assert_eq!(o.gateway.init_count, 2, "one restart");
    assert_eq!(o.gateway.eap_seen_unauthenticated, 0);
}

#[tokio::test(start_paused = true)]
async fn forged_reply_failing_auth_is_followed_by_a_genuine_one() {
    let o = run(Behaviour {
        forge_first_auth: true,
        ..Default::default()
    })
    .await;
    assert!(o.result.is_ok(), "{:?}", o.result.err());
    assert_eq!(o.gateway.init_count, 2, "one restart");
    assert_eq!(o.gateway.eap_seen_unauthenticated, 0);
}

#[tokio::test(start_paused = true)]
async fn no_eap_leaves_before_the_gateway_authenticates() {
    // Each response carries an EAP request the client must not answer.
    for (first_auth, needle) in [
        (FirstAuth::BadSignature, "gateway AUTH"),
        (FirstAuth::Missing, "no AUTH payload"),
        (FirstAuth::SharedKey, "AUTH method 2"),
    ] {
        let o = run(Behaviour {
            first_auth,
            ..Default::default()
        })
        .await;
        unproven_in_every_try(&o, needle);
        assert_eq!(
            o.gateway.eap_seen_unauthenticated, 0,
            "{needle}: an EAP response was sent to an unauthenticated gateway"
        );
        assert_eq!(o.gateway.init_count, MAX_ATTEMPTS, "{needle}");
        assert_eq!(
            o.gateway.deletes, 0,
            "{needle}: DELETE sent to an unauthenticated gateway"
        );
    }
}

/// strongSwan answers no more than five half-open IKE SAs of a client, and each refused try
/// leaves one. A timeout must neither hide the refusal nor make a proven one retryable.
#[tokio::test(start_paused = true)]
async fn a_gateway_that_stops_answering_does_not_hide_why_it_was_refused() {
    let answering = |answers| {
        run(Behaviour {
            first_auth: FirstAuth::BadSignature,
            init_answers: Some(answers),
            ..Default::default()
        })
    };
    unproven_in_every_try(&answering(2).await, "gateway AUTH");
    // A single refusal may be forged, so the session may still retry.
    match answering(1).await.result {
        Err(VpnError::Handshake(why)) => assert!(why.contains("gateway AUTH"), "{why}"),
        Err(e) => panic!("expected a handshake error, got {e:?}"),
        Ok(_) => panic!("connected"),
    }
    assert!(matches!(
        answering(0).await.result,
        Err(VpnError::Timeout { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn refusal_before_the_gateway_authenticates_restarts_and_is_never_a_final_rejection() {
    let o = run(Behaviour {
        first_auth_notify: Some(notify::AUTHENTICATION_FAILED),
        ..Default::default()
    })
    .await;
    unproven_in_every_try(&o, "IKE_AUTH refused: AUTHENTICATION_FAILED");
    assert_eq!(o.gateway.init_count, MAX_ATTEMPTS);
    assert_eq!(o.gateway.deletes, 0);
}

/// The gateway may be busy or out of addresses for a moment, and one try without an answer
/// leaves open whether it would have proven itself.
#[tokio::test(start_paused = true)]
async fn a_passing_refusal_is_no_failed_authentication() {
    for kind in [
        notify::TEMPORARY_FAILURE,
        notify::INTERNAL_ADDRESS_FAILURE,
        notify::NO_ADDITIONAL_SAS,
    ] {
        let o = run(Behaviour {
            first_auth_notify: Some(kind),
            ..Default::default()
        })
        .await;
        assert!(
            matches!(&o.result, Err(VpnError::Handshake(why)) if why.contains("IKE_AUTH refused")),
            "{kind}: {:?}",
            o.result.err()
        );
    }
}

/// A gateway that then insists on another group, or someone who forges that, does not make
/// two refused tries retryable.
#[tokio::test(start_paused = true)]
async fn an_unusable_group_does_not_hide_a_failed_authentication() {
    let o = run(Behaviour {
        first_auth: FirstAuth::BadSignature,
        invalid_ke_raw: Some(14),
        invalid_ke_after: 2,
        ..Default::default()
    })
    .await;
    unproven_in_every_try(&o, "gateway AUTH");
}

/// Two refused tries are a failed authentication, also if the third got no answer.
#[tokio::test(start_paused = true)]
async fn a_silent_try_does_not_hide_a_failed_authentication() {
    let o = run(Behaviour {
        first_auth_notify: Some(notify::AUTHENTICATION_FAILED),
        silent_first_sa: true,
        ..Default::default()
    })
    .await;
    unproven_in_every_try(&o, "IKE_AUTH refused: AUTHENTICATION_FAILED");
}

#[tokio::test(start_paused = true)]
async fn silence_after_the_init_reply_restarts_within_the_budget() {
    // As after a forged IKE_SA_INIT reply that won the race: the IKE SA it names never
    // answers IKE_AUTH.
    let o = run(Behaviour {
        silent_first_sa: true,
        ..Default::default()
    })
    .await;
    assert!(o.result.is_ok(), "{:?}", o.result.err());
    assert_eq!(o.gateway.init_count, 2);
    // The restart waits out FIRST_AUTH_WAIT and then completes before the connect
    // deadline (`run_with`'s 14 s).
    assert!(
        o.elapsed >= FIRST_AUTH_WAIT && o.elapsed < Duration::from_secs(14),
        "{:?}",
        o.elapsed
    );
}

#[tokio::test(start_paused = true)]
async fn one_loss_on_each_exchange_still_connects() {
    // IKE_SA_INIT, IKE_AUTH, EAP Identity, MSCHAPv2 response, MSCHAPv2 success, final AUTH.
    for n in 1..=6 {
        let o = run(Behaviour {
            drop_response: Some(n),
            eap_identity_round: true,
            ..Default::default()
        })
        .await;
        assert!(
            o.result.is_ok(),
            "loss on exchange {n}: {:?}",
            o.result.err()
        );
        assert!(o.gateway.dropped, "exchange {n} was not reached");
        // Recovered by a retransmit, not a restart.
        assert_eq!(o.result.unwrap().stats.attempts, 1, "exchange {n}");
    }
}

#[tokio::test(start_paused = true)]
async fn authenticated_failures_are_rejected() {
    let cases: Vec<(Behaviour, &str, &str)> = vec![
        (
            Behaviour::default(),
            "wrong-password",
            "EAP authentication failed",
        ),
        (
            Behaviour {
                corrupt_authenticator: true,
                ..Default::default()
            },
            PASSWORD,
            "authenticator response does not verify",
        ),
        (
            // EAP-MD5 instead of MSCHAPv2.
            Behaviour {
                replace_eap: Some((0, |id| vec![1, id, 0, 6, 4, 0])),
                ..Default::default()
            },
            PASSWORD,
            "EAP method 4 refused",
        ),
        (
            // A switch to EAP-MD5 after the Identity round.
            Behaviour {
                eap_identity_round: true,
                replace_eap: Some((1, |id| vec![1, id.wrapping_add(1), 0, 6, 4, 0])),
                ..Default::default()
            },
            PASSWORD,
            "EAP method 4 refused",
        ),
        (
            // EAP-Success in place of the MSCHAPv2 Success request.
            Behaviour {
                replace_eap: Some((1, |id| vec![3, id, 0, 4])),
                ..Default::default()
            },
            PASSWORD,
            "EAP-Success before the gateway proved",
        ),
        (
            Behaviour {
                final_bad_auth: true,
                ..Default::default()
            },
            PASSWORD,
            "does not verify",
        ),
        (
            Behaviour {
                final_without_auth: true,
                ..Default::default()
            },
            PASSWORD,
            "lacks the gateway's AUTH",
        ),
        (
            Behaviour {
                final_notify: Some(notify::AUTHENTICATION_FAILED),
                ..Default::default()
            },
            PASSWORD,
            "AUTHENTICATION_FAILED",
        ),
        (
            Behaviour {
                final_notify: Some(notify::INTERNAL_ADDRESS_FAILURE),
                ..Default::default()
            },
            PASSWORD,
            "INTERNAL_ADDRESS_FAILURE",
        ),
        (
            Behaviour {
                final_notify: Some(notify::TS_UNACCEPTABLE),
                ..Default::default()
            },
            PASSWORD,
            "TS_UNACCEPTABLE",
        ),
        (
            Behaviour {
                final_notify: Some(notify::FAILED_CP_REQUIRED),
                ..Default::default()
            },
            PASSWORD,
            "FAILED_CP_REQUIRED",
        ),
        (
            Behaviour {
                final_notify: Some(notify::NO_PROPOSAL_CHOSEN),
                ..Default::default()
            },
            PASSWORD,
            "NO_PROPOSAL_CHOSEN",
        ),
    ];
    for (b, password, needle) in cases {
        let o = run_with(b, password).await;
        rejected_with(&o, needle);
        assert_eq!(
            o.gateway.deletes, 1,
            "{needle}: the authenticated IKE SA was not deleted"
        );
        assert_eq!(
            o.gateway.init_count, 1,
            "{needle}: no restart after the gateway authenticated"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn silent_gateway_times_out_before_the_budget() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ca = TestCa::new("silent");
    let gateway = socket.local_addr().unwrap();
    let mut cfg = config(gateway, ca.pem.clone());
    cfg.gateway_id = GATEWAY.into();
    let start = Instant::now();
    let ex = Exchanger::connect(
        gateway,
        vpn_core::ConnectDeadline::new(Duration::from_secs(14), Duration::ZERO),
    )
    .await
    .unwrap();
    let r = establish(&cfg, &ex, gateway, UnixTime::now).await;
    assert!(matches!(r, Err(VpnError::Timeout { .. })), "{:?}", r.err());
    assert_eq!(Instant::now() - start, Duration::from_secs(14));
}

fn fragmenting(f: Fragmenting) -> Behaviour {
    Behaviour {
        fragment: Some(Fragmenting {
            chunk: if f.chunk == 0 { 200 } else { f.chunk },
            ..f
        }),
        ..Default::default()
    }
}

#[tokio::test(start_paused = true)]
async fn a_fragmented_first_response_connects_in_any_order_past_a_forgery() {
    for f in [
        Fragmenting::default(),
        Fragmenting {
            reversed: true,
            ..Default::default()
        },
        Fragmenting {
            forged_first: true,
            ..Default::default()
        },
    ] {
        let o = run(fragmenting(f)).await;
        o.result.unwrap();
        assert!(o.gateway.established);
        assert!(
            o.gateway.fragments_sent >= 3,
            "{}",
            o.gateway.fragments_sent
        );
        assert_eq!(o.gateway.eap_seen_unauthenticated, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn every_response_fragmented_connects_with_gcm_and_cbc() {
    for cbc_only in [None, Some(Integ::Sha256)] {
        let o = run(Behaviour {
            cbc_only,
            ..fragmenting(Fragmenting {
                every_response: true,
                chunk: 40,
                ..Default::default()
            })
        })
        .await;
        let sa = o.result.unwrap();
        assert!(o.gateway.established);
        assert_eq!(sa.tunnel.address, ASSIGNED);
        assert_eq!(sa.child.cipher, o.gateway.b.cipher());
        // EAP and the final AUTH with its configuration reply came in fragments too:
        // more than one per response.
        assert!(o.gateway.fragments_sent > 8, "{}", o.gateway.fragments_sent);
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_fragment_is_recovered_by_the_retransmission() {
    let o = run(fragmenting(Fragmenting {
        drop_last_once: true,
        ..Default::default()
    }))
    .await;
    o.result.unwrap();
    // The partial set, then the whole set again for the retransmitted request.
    let sent = o.gateway.fragments_sent;
    assert!(sent >= 5, "{sent}");
}

#[tokio::test(start_paused = true)]
async fn fragments_without_negotiated_fragmentation_are_ignored() {
    let o = run(fragmenting(Fragmenting {
        unannounced: true,
        ..Default::default()
    }))
    .await;
    assert!(o.result.is_err());
    assert!(!o.gateway.established);
    assert!(o.gateway.fragments_sent > 0);
    assert_eq!(o.gateway.eap_seen_unauthenticated, 0);
}

/// RouterOS 7 never answers a request on port 4500 whose initiator SPI starts with a zero
/// byte. An unfiltered random SPI passes all of these draws once in about 2500 runs.
#[test]
fn our_ike_spi_never_starts_with_a_zero_byte() {
    let rng = SystemRandom::new();
    let gw: SocketAddr = "192.0.2.1:4500".parse().unwrap();
    for _ in 0..2000 {
        let init = InitExchange::new(gw, &rng).unwrap();
        assert_ne!(init.request()[0], 0);
        assert_ne!(ike_spi(&rng).unwrap()[0], 0);
    }
}

#[test]
fn init_exchange_ignores_other_messages() {
    let rng = SystemRandom::new();
    let gw: SocketAddr = "192.0.2.1:4500".parse().unwrap();
    let mut init = InitExchange::new(gw, &rng).unwrap();
    let req = init.request().to_vec();
    let (h, payloads) = wire::decode_message(&req).unwrap();
    assert_eq!(h.exchange, exchange::IKE_SA_INIT);
    assert_eq!(h.flags, flags::INITIATOR);
    let kinds: Vec<u8> = payloads.iter().map(Payload::kind).collect();
    assert_eq!(
        kinds,
        vec![
            payload_type::SA,
            payload_type::KE,
            payload_type::NONCE,
            41,
            41,
            41,
            41
        ]
    );
    let notifies: Vec<u16> = payloads
        .iter()
        .filter_map(|p| match p {
            Payload::Notify(n) => Some(n.kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        notifies[2..],
        [
            notify::SIGNATURE_HASH_ALGORITHMS,
            notify::FRAGMENTATION_SUPPORTED
        ]
    );
    assert!(
        payloads
            .iter()
            .any(|p| matches!(p, Payload::Ke { group: 19, data } if data.len() == 64))
    );
    // Our own request echoed back, a response for another SPI, garbage: all ignored.
    let mut other = h;
    other.flags = flags::RESPONSE;
    other.spi_i = [9; 8];
    for msg in [
        req.clone(),
        wire::encode_message(&other, &[]),
        vec![1, 2, 3],
    ] {
        assert!(matches!(
            init.on_message(&msg, &rng),
            InitEvent::Ignore(None)
        ));
    }
    // A COOKIE longer than 64 bytes is not echoed.
    let mut resp = h;
    resp.flags = flags::RESPONSE;
    let long = wire::encode_message(
        &resp,
        &[Payload::Notify(Notify::new(notify::COOKIE, vec![1; 65]))],
    );
    assert!(matches!(
        init.on_message(&long, &rng),
        InitEvent::Ignore(Some(_))
    ));
    // NAT_DETECTION_DESTINATION_IP hashes SPIi, a zero SPIr and the gateway address.
    let nat_dst = payloads
        .iter()
        .find_map(|p| match p {
            Payload::Notify(n) if n.kind == notify::NAT_DETECTION_DESTINATION_IP => {
                Some(n.data.clone())
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(nat_dst, nat_hash(&h.spi_i, &[0; 8], gw));
}

#[test]
fn unusable_assigned_addresses_are_refused() {
    let any = TrafficSelector {
        ip_protocol: 0,
        start_port: 0,
        end_port: 65535,
        start: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        end: IpAddr::V4(Ipv4Addr::BROADCAST),
    };
    for (address, ok) in [
        (ASSIGNED, true),
        (Ipv4Addr::UNSPECIFIED, false),
        (Ipv4Addr::BROADCAST, false),
        (Ipv4Addr::new(224, 0, 0, 1), false),
        (Ipv4Addr::LOCALHOST, false),
    ] {
        let cp = Configuration {
            cfg_type: cfg::REPLY,
            attributes: vec![(cfg::INTERNAL_IP4_ADDRESS, address.octets().to_vec())],
        };
        let r = tunnel_params(Some(cp), Some(vec![any]), Some(vec![any]), false);
        assert_eq!(r.is_ok(), ok, "{address}: {r:?}");
    }
}

#[test]
fn configuration_subnets_and_netmask_are_parsed() {
    let any = TrafficSelector {
        ip_protocol: 0,
        start_port: 0,
        end_port: 65535,
        start: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        end: IpAddr::V4(Ipv4Addr::BROADCAST),
    };
    let cp = Configuration {
        cfg_type: cfg::REPLY,
        attributes: vec![
            (cfg::INTERNAL_IP4_ADDRESS, ASSIGNED.octets().to_vec()),
            (cfg::INTERNAL_IP4_NETMASK, vec![255, 255, 255, 0]),
            (cfg::INTERNAL_IP4_SUBNET, vec![10, 20, 3, 7, 255, 255, 0, 0]),
            // Non-contiguous: skipped.
            (cfg::INTERNAL_IP4_SUBNET, vec![10, 30, 0, 0, 255, 0, 255, 0]),
            // Wrong length: skipped.
            (cfg::INTERNAL_IP4_SUBNET, vec![10, 40, 0, 0]),
        ],
    };
    let params = tunnel_params(Some(cp), Some(vec![any]), Some(vec![any]), false).unwrap();
    let got: Vec<String> = params.subnets.iter().map(ToString::to_string).collect();
    // The netmask names the address pool, which never narrows the routes.
    assert_eq!(got, ["10.20.0.0/16".to_string()]);
    // A netmask alone leaves a full tunnel full.
    let cp = Configuration {
        cfg_type: cfg::REPLY,
        attributes: vec![
            (cfg::INTERNAL_IP4_ADDRESS, ASSIGNED.octets().to_vec()),
            (cfg::INTERNAL_IP4_NETMASK, vec![255, 255, 255, 0]),
        ],
    };
    let params = tunnel_params(Some(cp), Some(vec![any]), Some(vec![any]), false).unwrap();
    assert!(params.subnets.is_empty());
}

fn reply_params(
    attributes: Vec<(u16, Vec<u8>)>,
    tsi: Vec<TrafficSelector>,
    ipv6: bool,
) -> Result<TunnelParams, String> {
    let cp = Configuration {
        cfg_type: cfg::REPLY,
        attributes,
    };
    tunnel_params(
        Some(cp),
        Some(tsi),
        Some(vec![any_ipv4(), any_ipv6()]),
        ipv6,
    )
}

fn both_addresses(ipv6: Vec<u8>) -> Vec<(u16, Vec<u8>)> {
    vec![
        (cfg::INTERNAL_IP4_ADDRESS, ASSIGNED.octets().to_vec()),
        (cfg::INTERNAL_IP6_ADDRESS, ipv6),
    ]
}

#[test]
fn an_ipv6_reply_is_read_only_when_asked_for() {
    let dns: Ipv6Addr = "fd00:d1::53".parse().unwrap();
    let inside: Ipv6Addr = "fd00:d1::9".parse().unwrap();
    let mut attributes = both_addresses(with_prefix(ASSIGNED6, 64));
    attributes.extend([
        // The second address is not ours to use.
        (cfg::INTERNAL_IP6_ADDRESS, with_prefix(inside, 64)),
        (cfg::INTERNAL_IP6_DNS, dns.octets().to_vec()),
        (cfg::INTERNAL_IP6_SUBNET, with_prefix(inside, 64)),
        // Wrong lengths and an impossible prefix: skipped.
        (cfg::INTERNAL_IP6_DNS, vec![0; 15]),
        (cfg::INTERNAL_IP6_SUBNET, dns.octets().to_vec()),
        (cfg::INTERNAL_IP6_SUBNET, with_prefix(dns, 129)),
    ]);
    let tsi = vec![any_ipv4(), any_ipv6()];
    let params = reply_params(attributes.clone(), tsi.clone(), true).unwrap();
    assert_eq!(params.address, ASSIGNED);
    assert_eq!(params.address6, Some(ASSIGNED6));
    assert_eq!(params.dns, [IpAddr::V6(dns)]);
    assert_eq!(params.subnets6, ["fd00:d1::/64".parse().unwrap()]);

    let params = reply_params(attributes, tsi.clone(), false).unwrap();
    assert_eq!(params.address6, None);
    assert!(params.dns.is_empty() && params.subnets6.is_empty());

    // An address without its prefix length is none.
    let short = both_addresses(ASSIGNED6.octets().to_vec());
    assert_eq!(reply_params(short, tsi, true).unwrap().address6, None);
}

#[test]
fn an_ipv6_address_must_be_a_host_inside_tsi() {
    let any = vec![any_ipv4(), any_ipv6()];
    for bad in ["::", "::1", "ff02::1", "fe80::1", "::ffff:10.0.0.1"] {
        let r = reply_params(
            both_addresses(with_prefix(bad.parse().unwrap(), 64)),
            any.clone(),
            true,
        );
        assert!(
            matches!(&r, Err(e) if e.contains("unusable address")),
            "{bad}: {r:?}"
        );
    }
    let assigned = both_addresses(with_prefix(ASSIGNED6, 64));
    let other = TrafficSelector {
        start: "fd00:d1::3".parse().unwrap(),
        ..any_ipv6()
    };
    let r = reply_params(assigned.clone(), vec![any_ipv4(), other], true);
    assert!(
        matches!(&r, Err(e) if e.contains("TSi does not contain")),
        "{r:?}"
    );
    // The gateway narrowed the offer to IPv4: its IPv6 address is of no use.
    let narrowed = reply_params(assigned.clone(), vec![any_ipv4()], true).unwrap();
    assert_eq!(narrowed.address6, None);
    // IPv4 stays required.
    let only6 = assigned[1..].to_vec();
    assert!(reply_params(only6, any.clone(), true).is_err());
    assert!(reply_params(assigned, vec![any_ipv6()], true).is_err());
}

/// What a gateway saw before this client knew IPv6, written out from RFC 7296 §3.13 and
/// §3.15: a client that does not ask for IPv6 sends exactly that.
#[test]
fn the_request_changes_only_when_ipv6_is_asked_for() {
    let bytes = |ipv6: bool| {
        let request = child_request([1, 2, 3, 4], ipv6);
        assert!(matches!(request[1], Payload::Sa(_)));
        let without_sa: Vec<Payload> = request
            .into_iter()
            .filter(|p| !matches!(p, Payload::Sa(_)))
            .collect();
        wire::encode_payloads(&without_sa).1
    };
    let any4 = "07000010 0000ffff 00000000 ffffffff";
    let any6 = format!("08000028 0000ffff {} {}", "00".repeat(16), "ff".repeat(16));
    let v4_request = [
        "2c000018 01000000 00010000 00020000 00030000 000d0000",
        "2d000018 01000000",
        any4,
        "00000018 01000000",
        any4,
    ]
    .concat();
    assert_eq!(bytes(false), hex(&v4_request));
    let dual_request = [
        "2c000024 01000000 00010000 00020000 00030000 000d0000 00080000 000a0000 000f0000",
        "2d000040 02000000",
        any4,
        &any6,
        "00000040 02000000",
        any4,
        &any6,
    ]
    .concat();
    assert_eq!(bytes(true), hex(&dual_request));
}

#[tokio::test(start_paused = true)]
async fn a_refusal_names_the_ipv6_setting_only_when_it_was_asked_for() {
    let refusals = [
        (notify::TS_UNACCEPTABLE, "TS_UNACCEPTABLE"),
        (notify::SINGLE_PAIR_REQUIRED, "SINGLE_PAIR_REQUIRED"),
    ];
    for (kind, name) in refusals {
        for (authenticated, ipv6) in [(true, false), (true, true), (false, false), (false, true)] {
            let b = Behaviour {
                final_notify: authenticated.then_some(kind),
                first_auth_notify: (!authenticated).then_some(kind),
                ..Default::default()
            };
            let o = run_as(b, |cfg| {
                cfg.eap_password = Some(crate::config::EapPassword::new(PASSWORD.into()));
                cfg.ipv6 = ipv6;
            })
            .await;
            let why = match (&o.result, authenticated) {
                (Err(VpnError::Rejected(why)), true)
                | (Err(VpnError::AuthenticationFailed(why)), false) => why,
                (other, _) => panic!("{name}: {:?}", other.as_ref().err()),
            };
            assert!(why.contains(name), "{why}");
            assert_eq!(why.contains("ipv6 setting"), ipv6, "{why}");
            if authenticated {
                assert_eq!(o.gateway.init_count, 1, "no second try without IPv6");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_gateway_insisting_on_modp_2048_names_the_workaround() {
    let o = run(Behaviour {
        invalid_ke_raw: Some(14),
        ..Default::default()
    })
    .await;
    match o.result {
        Err(VpnError::Handshake(why)) => {
            assert!(
                why.contains("group 14") && why.contains("DH group 20"),
                "{why}"
            );
        }
        other => panic!("{:?}", other.err()),
    }
    // Any other unusable group stays a plain timeout.
    let o = run(Behaviour {
        invalid_ke_raw: Some(2),
        ..Default::default()
    })
    .await;
    assert!(
        matches!(o.result, Err(VpnError::Timeout { .. })),
        "{:?}",
        o.result.err()
    );
}
