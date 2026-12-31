//! The IKEv2 initiator handshake (RFC 7296 §1.2, §2.16): `IKE_SA_INIT`, then `IKE_AUTH`
//! with a certificate-authenticated gateway and an EAP-MSCHAPv2 client, ending with the
//! virtual address and one child SA.
//!
//! [`InitExchange`] and [`AuthSession`] are sans-I/O: they build requests and judge
//! responses. [`establish`] drives them over an [`Exchanger`].
//!
//! Trust follows what has been authenticated:
//! - Everything before the gateway's signature verifies is unauthenticated: `IKE_SA_INIT`
//!   replies and notifications, and the first `IKE_AUTH` response up to its AUTH check.
//!   A failure there restarts the handshake with fresh state (at most twice) so a forged
//!   reply cannot block the genuine one, and refusal notifies in `IKE_SA_INIT` never make
//!   the connection terminal. ring's ephemeral keys are single-use, so a second
//!   `IKE_SA_INIT` reply cannot be tried with the same key share; a restart replaces that.
//! - No EAP data leaves the client before the gateway's certificate chain, identity and
//!   AUTH signature have verified.
//! - After that, refusals and failed checks are final (`Rejected`).
//!
//! The client offers IKE fragmentation (RFC 7383) and, when the gateway agrees, accepts
//! `IKE_AUTH` responses in Encrypted Fragments: a gateway with an RSA certificate can
//! send a first response above common path MTUs. Each fragment is authenticated before
//! it is kept, and a partial set is dropped with the request it answers. The client's own
//! requests stay unfragmented, and messages after the handshake are not reassembled.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use rustls_pki_types::UnixTime;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::mpsc;
use tokio::time::Instant;
use vpn_core::{
    LegacyMechanism, LegacyReporter, SecurityPolicy, SessionEvent, VpnError, is_tunnel_unicast_v6,
    sanitize_text,
};
use vpn_ppp_eap::{Action, Peer, PeerFactory};

use crate::auth::{self, METHOD_SHARED_KEY};
use crate::config::{EAP_TLS_POLICY, IkePresharedKey, IpsecConfig, client_id, eap_id};
use crate::eap::{EapError, EapPeer, EapStep, Msk};
use crate::exchange::{ExchangeError, Exchanger, SaContext, Verdict, informational};
use crate::keys::{self, ChildKeys, DhGroup, IkeKeys, KeyShare, Role, Secret};
#[cfg(feature = "l2tp")]
use crate::l2tp_policy::Nat;
use crate::proposal::{self, Cipher, GROUPS, IkeSuite};
use crate::sk::{IkeSaCrypto, Reassembly};
use crate::verifier::{AUTH_RSA_SHA1, GatewayId, GatewayTrust, VerifiedGateway, verify_gateway};
use crate::wire::{
    self, Configuration, Delete, Header, Identification, Notify, Payload, TrafficSelector, cfg,
    exchange, flags, notify, protocol,
};

/// Bytes of our nonce.
pub(crate) const NONCE_LEN: usize = 32;
/// Most COOKIE retries per handshake attempt.
const MAX_COOKIES: u8 = 2;
/// Longest cookie accepted (RFC 7296 §2.6: 1 to 64 octets).
const MAX_COOKIE_LEN: usize = 64;
/// Handshake attempts: the first plus two restarts after an unauthenticated failure.
const MAX_ATTEMPTS: usize = 3;
/// Longest wait for the first IKE_AUTH response, whose AUTH proves the gateway. A full
/// IKE_SA_INIT reply that is followed by silence is treated like one that fails AUTH: the
/// handshake restarts instead of spending the whole connect budget on it.
const FIRST_AUTH_WAIT: Duration = Duration::from_secs(5);
/// Longest wait for the gateway to acknowledge the DELETE sent after an authenticated
/// failure.
const DELETE_WAIT: Duration = Duration::from_secs(2);
/// The IANA number of the MODP-2048 group, which is not offered.
const MODP_2048: u16 = 14;
/// Why a gateway that insists on MODP-2048 cannot be reached, and the fix.
const MODP_NOTE: &str = "gateway wants KE group 14 (MODP-2048), which this client does not \
                         offer; add DH group 20 (ECP-256) to the gateway's phase 1 proposal";
/// How long the client waits on the MSCHAPv2 verdict before it reports a pending push.
const PUSH_NOTICE_AFTER: Duration = Duration::from_secs(5);
/// Longest server text kept in an error.
const MAX_TEXT: usize = 128;
/// `SIGNATURE_HASH_ALGORITHMS` data: SHA2-256 (2) and SHA2-384 (3), the hashes the
/// verifier accepts with ECDSA. SHA2-512 is not offered: a responder that prefers the
/// strongest hash, as FortiGate does, would sign with ecdsa-with-SHA512, which ring
/// cannot verify.
const SIGNATURE_HASHES: [u8; 4] = [0, 2, 0, 3];
/// CERT encoding: X.509 Certificate - Signature.
const CERT_X509_SIGNATURE: u8 = 4;

/// What an established IKE SA carries into the data path.
pub(crate) struct IkeSa {
    /// Our IKE SPI.
    pub(crate) spi_i: [u8; 8],
    /// The gateway's IKE SPI.
    pub(crate) spi_r: [u8; 8],
    /// SK payload keys and the outbound IV counter, moved from the handshake.
    pub(crate) crypto: IkeSaCrypto,
    /// Message id of our next request.
    pub(crate) next_request_id: u32,
    /// Message id the gateway's next request must carry.
    pub(crate) next_peer_request_id: u32,
    /// The negotiated algorithms: SK payload protection, PRF and KE group.
    pub(crate) suite: IkeSuite,
    /// We are the original initiator of this IKE SA (RFC 7296 §2.2) and set the I flag.
    /// True after the handshake; a rekey the gateway starts makes it the original
    /// initiator of the new IKE SA.
    pub(crate) original_initiator: bool,
    /// `SK_d`, for any later child SA.
    pub(crate) sk_d: Secret,
    /// The child SA.
    pub(crate) child: ChildSa,
    /// Address, DNS and routes from the gateway.
    pub(crate) tunnel: TunnelParams,
    /// The gateway's `AUTH_LIFETIME` (RFC 4478): how long after the handshake it wants
    /// the client to authenticate again. It cannot reauthenticate itself when the
    /// client used EAP, so it deletes the IKE SA when this ends.
    pub(crate) auth_lifetime: Option<Duration>,
    /// The address translation a transport child runs over.
    #[cfg(feature = "l2tp")]
    pub(crate) nat: Nat,
    /// How the handshake went.
    pub(crate) stats: HandshakeStats,
}

/// How the handshake that produced an [`IkeSa`] went.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HandshakeStats {
    /// Handshake attempts, counting restarts.
    pub(crate) attempts: usize,
    /// COOKIEs echoed in the successful attempt.
    pub(crate) cookies: u8,
    /// The KE group requested by INVALID_KE_PAYLOAD in the successful attempt, if any.
    pub(crate) ke_retry_group: Option<u16>,
}

/// A child SA: the one negotiated in `IKE_AUTH`, or one that rekeyed it.
pub(crate) struct ChildSa {
    /// SPI the gateway puts on packets to us.
    pub(crate) inbound_spi: [u8; 4],
    /// SPI we put on packets to the gateway.
    pub(crate) outbound_spi: [u8; 4],
    /// Encryption and integrity.
    pub(crate) cipher: Cipher,
    /// Keys of the exchange that created the SA.
    pub(crate) keys: ChildKeys,
    /// Our side in that exchange: as initiator we seal with `encr_i`, as responder with
    /// `encr_r`.
    pub(crate) role: Role,
}

/// Tunnel parameters the gateway assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunnelParams {
    /// The virtual IPv4 address.
    pub(crate) address: Ipv4Addr,
    /// The virtual IPv6 address, if we asked for one and the gateway's TSi covers it.
    pub(crate) address6: Option<Ipv6Addr>,
    /// DNS servers, possibly none.
    pub(crate) dns: Vec<IpAddr>,
    /// The gateway's traffic selectors: networks reached through the tunnel.
    pub(crate) routes: Vec<TrafficSelector>,
    /// Our traffic selectors as the gateway narrowed them (its TSi), which a CHILD SA
    /// rekey we start proposes again.
    pub(crate) local_selectors: Vec<TrafficSelector>,
    /// Networks the configuration reply names (`INTERNAL_IP4_SUBNET`, and the network
    /// of `INTERNAL_IP4_NETMASK`), in order, possibly none. They narrow `routes`, never
    /// widen them.
    pub(crate) subnets: Vec<Ipv4Net>,
    /// The same for IPv6 (`INTERNAL_IP6_SUBNET`).
    pub(crate) subnets6: Vec<Ipv6Net>,
}

/// A failure in one handshake attempt.
#[derive(Debug)]
pub(crate) enum Failure {
    /// Before the gateway authenticated: the attempt may be restarted. If no attempt
    /// succeeds, the last such error is reported as retryable, never as `Rejected`.
    Unauthenticated(VpnError),
    /// After the gateway authenticated, or a local failure: final.
    Final(VpnError),
}

fn rejected(what: impl Into<String>) -> VpnError {
    VpnError::Rejected(what.into())
}

fn notify_name(kind: u16) -> String {
    match kind {
        notify::NO_PROPOSAL_CHOSEN => "NO_PROPOSAL_CHOSEN".into(),
        notify::INVALID_KE_PAYLOAD => "INVALID_KE_PAYLOAD".into(),
        notify::AUTHENTICATION_FAILED => "AUTHENTICATION_FAILED".into(),
        notify::TS_UNACCEPTABLE => "TS_UNACCEPTABLE".into(),
        notify::SINGLE_PAIR_REQUIRED => "SINGLE_PAIR_REQUIRED".into(),
        notify::FAILED_CP_REQUIRED => "FAILED_CP_REQUIRED".into(),
        notify::INTERNAL_ADDRESS_FAILURE => "INTERNAL_ADDRESS_FAILURE".into(),
        notify::INVALID_SYNTAX => "INVALID_SYNTAX".into(),
        notify::TEMPORARY_FAILURE => "TEMPORARY_FAILURE".into(),
        notify::NO_ADDITIONAL_SAS => "NO_ADDITIONAL_SAS".into(),
        notify::UNSUPPORTED_CRITICAL_PAYLOAD => "UNSUPPORTED_CRITICAL_PAYLOAD".into(),
        other => format!("notify {other}"),
    }
}

pub(crate) fn random<const N: usize>(rng: &dyn SecureRandom) -> Result<[u8; N], VpnError> {
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| VpnError::Engine("random generator failed".into()))?;
    Ok(out)
}

/// A random SPI for our side of an IKE SA, or an IKEv1 cookie. Its first byte is never 0:
/// RouterOS 7 silently drops a request on port 4500 whose initiator SPI starts with one,
/// right after the four zero bytes of the non-ESP marker. This also rules out the zero SPI,
/// which RFC 7296 §3.1 forbids.
pub(crate) fn ike_spi(rng: &dyn SecureRandom) -> Result<[u8; 8], VpnError> {
    loop {
        let spi = random::<8>(rng)?;
        if spi[0] != 0 {
            return Ok(spi);
        }
    }
}

/// A random inbound ESP SPI outside 0..=255: 0 would read as the non-ESP marker on port
/// 4500 and 1..=255 are reserved (RFC 4303 §2.1).
pub(crate) fn inbound_spi(rng: &dyn SecureRandom) -> Result<[u8; 4], VpnError> {
    loop {
        let spi = random::<4>(rng)?;
        if u32::from_be_bytes(spi) > 255 {
            return Ok(spi);
        }
    }
}

/// Why the gateway refused IKE_AUTH. Some gateways refuse the whole tunnel over the IPv6
/// part of our request instead of leaving it out, so the text names the setting.
fn refusal(kind: u16, asked_ipv6: bool) -> String {
    let why = format!("IKE_AUTH refused: {}", notify_name(kind));
    let about_addresses = matches!(
        kind,
        notify::TS_UNACCEPTABLE
            | notify::SINGLE_PAIR_REQUIRED
            | notify::FAILED_CP_REQUIRED
            | notify::INTERNAL_ADDRESS_FAILURE
    );
    if asked_ipv6 && about_addresses {
        format!("{why} (the request asked for IPv6 too: try it without the ipv6 setting)")
    } else {
        why
    }
}

/// A refusal of IKE_AUTH before the gateway authenticated. A state of the gateway that
/// passes is no failed authentication, so it stays retryable.
fn refused_unauthenticated(kind: u16, asked_ipv6: bool) -> Failure {
    let why = refusal(kind, asked_ipv6);
    Failure::Unauthenticated(match kind {
        notify::TEMPORARY_FAILURE
        | notify::INTERNAL_ADDRESS_FAILURE
        | notify::NO_ADDITIONAL_SAS => {
            VpnError::Handshake(format!("{why} (before the gateway authenticated)"))
        }
        _ => rejected(why),
    })
}

/// The data of every notify of `kind`, in order.
fn notify_data(payloads: &[Payload], kind: u16) -> Vec<Vec<u8>> {
    payloads
        .iter()
        .filter_map(|p| match p {
            Payload::Notify(n) if n.kind == kind => Some(n.data.clone()),
            _ => None,
        })
        .collect()
}

/// `NAT_DETECTION_DESTINATION_IP` data: SHA-1(SPIi | SPIr | IP | port) (RFC 7296 §2.23).
fn nat_hash(spi_i: &[u8; 8], spi_r: &[u8; 8], addr: SocketAddr) -> Vec<u8> {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(spi_i);
    ctx.update(spi_r);
    match addr.ip() {
        IpAddr::V4(a) => ctx.update(&a.octets()),
        IpAddr::V6(a) => ctx.update(&a.octets()),
    }
    ctx.update(&addr.port().to_be_bytes());
    ctx.finish().as_ref().to_vec()
}

/// One `IKE_SA_INIT` exchange: our request (rebuilt after COOKIE or INVALID_KE) and the
/// judgement of each reply.
pub(crate) struct InitExchange {
    spi_i: [u8; 8],
    ni: [u8; NONCE_LEN],
    share: KeyShare,
    nat_source: [u8; 20],
    nat_destination: Vec<u8>,
    cookie: Option<Vec<u8>>,
    cookies: u8,
    ke_retried: bool,
    request: Vec<u8>,
}

/// What an `IKE_SA_INIT` reply means.
pub(crate) enum InitEvent {
    /// Not for this exchange, or unusable; keep waiting. The text, if any, explains an
    /// unauthenticated refusal for the final error.
    Ignore(Option<String>),
    /// The request was rebuilt (COOKIE or INVALID_KE); send the new one.
    Resend,
    /// A full reply to continue with.
    Reply(InitReply),
    /// A local failure: the handshake cannot go on.
    Failed(VpnError),
}

/// A well-formed full `IKE_SA_INIT` reply.
pub(crate) struct InitReply {
    spi_r: [u8; 8],
    suite: IkeSuite,
    nr: Vec<u8>,
    ke: Vec<u8>,
    raw: Vec<u8>,
    /// The reply carried `FRAGMENTATION_SUPPORTED`.
    fragmentation: bool,
    /// The gateway's `NAT_DETECTION_SOURCE_IP` hashes, and its
    /// `NAT_DETECTION_DESTINATION_IP` hash if it sent exactly one.
    nat_sources: Vec<Vec<u8>>,
    nat_destination: Option<Vec<u8>>,
}

/// Everything `IKE_AUTH` needs from `IKE_SA_INIT`.
pub(crate) struct InitDone {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    suite: IkeSuite,
    ni: Vec<u8>,
    nr: Vec<u8>,
    /// Our final `IKE_SA_INIT` request (`RealMessage1`).
    request: Vec<u8>,
    /// The gateway's reply (`RealMessage2`).
    response: Vec<u8>,
    keys: IkeKeys,
    /// Both sides support IKE fragmentation.
    fragmentation: bool,
}

impl InitExchange {
    /// A fresh exchange: new SPI, nonce and key share for the first offered group.
    pub(crate) fn new(gateway: SocketAddr, rng: &dyn SecureRandom) -> Result<Self, VpnError> {
        let spi_i = ike_spi(rng)?;
        let share =
            KeyShare::generate(GROUPS[0], rng).map_err(|e| VpnError::Engine(e.to_string()))?;
        let mut init = Self {
            spi_i,
            ni: random(rng)?,
            share,
            nat_source: random(rng)?,
            nat_destination: nat_hash(&spi_i, &[0; 8], gateway),
            cookie: None,
            cookies: 0,
            ke_retried: false,
            request: Vec::new(),
        };
        init.build();
        Ok(init)
    }

    /// The current request.
    pub(crate) fn request(&self) -> &[u8] {
        &self.request
    }

    /// COOKIEs echoed so far and the group of an INVALID_KE retry.
    fn stats(&self, attempts: usize) -> HandshakeStats {
        HandshakeStats {
            attempts,
            cookies: self.cookies,
            ke_retry_group: self.ke_retried.then(|| self.share.group().id()),
        }
    }

    fn build(&mut self) {
        let mut payloads = Vec::new();
        if let Some(cookie) = &self.cookie {
            payloads.push(Payload::Notify(Notify::new(notify::COOKIE, cookie.clone())));
        }
        payloads.extend([
            Payload::Sa(proposal::ike_offer()),
            Payload::Ke {
                group: self.share.group().id(),
                data: self.share.public_value().to_vec(),
            },
            Payload::Nonce(self.ni.to_vec()),
            Payload::Notify(Notify::new(
                notify::NAT_DETECTION_SOURCE_IP,
                self.nat_source.to_vec(),
            )),
            Payload::Notify(Notify::new(
                notify::NAT_DETECTION_DESTINATION_IP,
                self.nat_destination.clone(),
            )),
            Payload::Notify(Notify::new(
                notify::SIGNATURE_HASH_ALGORITHMS,
                SIGNATURE_HASHES.to_vec(),
            )),
            Payload::Notify(Notify::new(notify::FRAGMENTATION_SUPPORTED, Vec::new())),
        ]);
        let header = Header {
            spi_i: self.spi_i,
            spi_r: [0; 8],
            exchange: exchange::IKE_SA_INIT,
            flags: flags::INITIATOR,
            message_id: 0,
        };
        self.request = wire::encode_message(&header, &payloads);
    }

    /// Judges one received message.
    pub(crate) fn on_message(&mut self, msg: &[u8], rng: &dyn SecureRandom) -> InitEvent {
        let Ok((h, payloads)) = wire::decode_message(msg) else {
            return InitEvent::Ignore(None);
        };
        if h.spi_i != self.spi_i
            || h.exchange != exchange::IKE_SA_INIT
            || !h.is_response()
            || h.message_id != 0
        {
            return InitEvent::Ignore(None);
        }
        let notifies: Vec<&Notify> = payloads
            .iter()
            .filter_map(|p| {
                if let Payload::Notify(n) = p {
                    Some(n)
                } else {
                    None
                }
            })
            .collect();
        if let Some(n) = notifies.iter().find(|n| n.kind == notify::COOKIE) {
            if self.cookies >= MAX_COOKIES || n.data.is_empty() || n.data.len() > MAX_COOKIE_LEN {
                return InitEvent::Ignore(Some("gateway kept demanding a COOKIE".into()));
            }
            self.cookies += 1;
            self.cookie = Some(n.data.clone());
            self.build();
            return InitEvent::Resend;
        }
        if let Some(n) = notifies
            .iter()
            .find(|n| n.kind == notify::INVALID_KE_PAYLOAD)
        {
            let wanted = <[u8; 2]>::try_from(n.data.as_slice())
                .ok()
                .map(u16::from_be_bytes);
            let group = wanted
                .and_then(DhGroup::from_id)
                .filter(|g| GROUPS.contains(g));
            return match group {
                Some(g) if !self.ke_retried && g != self.share.group() => {
                    match KeyShare::generate(g, rng) {
                        Ok(share) => {
                            self.ke_retried = true;
                            self.share = share;
                            self.build();
                            InitEvent::Resend
                        }
                        Err(_) => {
                            InitEvent::Failed(VpnError::Engine("random generator failed".into()))
                        }
                    }
                }
                _ if wanted == Some(MODP_2048) => InitEvent::Ignore(Some(MODP_NOTE.into())),
                _ => InitEvent::Ignore(Some(format!(
                    "gateway wants KE group {wanted:?}, which cannot be used"
                ))),
            };
        }
        if let Some(n) = notifies.iter().find(|n| n.is_error()) {
            return InitEvent::Ignore(Some(format!(
                "IKE_SA_INIT refused: {}",
                notify_name(n.kind)
            )));
        }
        match self.parse_reply(&h, &payloads, msg) {
            Ok(r) => InitEvent::Reply(r),
            Err(why) => InitEvent::Ignore(Some(why)),
        }
    }

    fn parse_reply(
        &self,
        h: &Header,
        payloads: &[Payload],
        raw: &[u8],
    ) -> Result<InitReply, String> {
        if h.spi_r == [0; 8] {
            return Err("IKE_SA_INIT reply without a responder SPI".into());
        }
        let (mut sa, mut ke, mut nr) = (None, None, None);
        for p in payloads {
            match p {
                Payload::Sa(s) => sa = Some(s),
                Payload::Ke { group, data } => ke = Some((*group, data)),
                Payload::Nonce(n) => nr = Some(n),
                _ => {}
            }
        }
        let (Some(sa), Some((group, ke)), Some(nr)) = (sa, ke, nr) else {
            return Err("IKE_SA_INIT reply lacks SA, KE or nonce".into());
        };
        let suite = proposal::select_ike(sa).map_err(|e| format!("IKE_SA_INIT reply: {e}"))?;
        if suite.group != self.share.group()
            || group != suite.group.id()
            || ke.len() != suite.group.public_len()
        {
            return Err("IKE_SA_INIT reply KE does not match the selected group".into());
        }
        Ok(InitReply {
            spi_r: h.spi_r,
            suite,
            nr: nr.clone(),
            ke: ke.clone(),
            raw: raw.to_vec(),
            fragmentation: payloads.iter().any(
                |p| matches!(p, Payload::Notify(n) if n.kind == notify::FRAGMENTATION_SUPPORTED),
            ),
            nat_sources: notify_data(payloads, notify::NAT_DETECTION_SOURCE_IP),
            nat_destination: Some(notify_data(payloads, notify::NAT_DETECTION_DESTINATION_IP))
                .filter(|d| d.len() == 1)
                .and_then(|mut d| d.pop()),
        })
    }

    /// What the gateway's NAT detection (RFC 7296 §2.23) shows: whether it saw our
    /// datagram come from `local`, and whether one of its source hashes names `gateway`,
    /// the address we sent to. `None` when it sent no detection. The reply is not yet
    /// authenticated; the gateway's AUTH later covers these bytes.
    #[cfg(feature = "l2tp")]
    pub(crate) fn translation(
        &self,
        reply: &InitReply,
        local: SocketAddr,
        gateway: SocketAddr,
    ) -> Option<Nat> {
        let hash = |addr| nat_hash(&self.spi_i, &reply.spi_r, addr);
        let destination = reply.nat_destination.as_deref()?;
        if reply.nat_sources.is_empty() {
            return None;
        }
        Some(Nat {
            local: destination != hash(local).as_slice(),
            peer: reply.nat_sources.iter().all(|s| *s != hash(gateway)),
        })
    }

    /// Computes the IKE SA keys from a reply. Consumes the key share.
    pub(crate) fn complete(self, reply: InitReply) -> Result<InitDone, Failure> {
        let shared = self.share.agree(&reply.ke).map_err(|e| {
            Failure::Unauthenticated(VpnError::Handshake(format!("IKE_SA_INIT: {e}")))
        })?;
        let prf = reply.suite.prf;
        let seed = keys::skeyseed(prf, &self.ni, &reply.nr, &shared);
        let keys = keys::derive_ike_keys(
            prf,
            reply.suite.cipher,
            &seed,
            &self.ni,
            &reply.nr,
            &self.spi_i,
            &reply.spi_r,
        )
        .map_err(|e| Failure::Final(VpnError::Engine(e.to_string())))?;
        Ok(InitDone {
            spi_i: self.spi_i,
            spi_r: reply.spi_r,
            suite: reply.suite,
            ni: self.ni.to_vec(),
            nr: reply.nr,
            request: self.request,
            response: reply.raw,
            keys,
            fragmentation: reply.fragmentation,
        })
    }
}

/// The SPIs of [`InitDone::pinned`]: ours, then the gateway's.
#[cfg(any(test, feature = "testing"))]
pub(crate) const PINNED_SPIS: ([u8; 8], [u8; 8]) = ([0x1a; 8], [0x2b; 8]);

#[cfg(any(test, feature = "testing"))]
impl InitDone {
    /// A completed `IKE_SA_INIT` for `suite` with fixed SPIs ([`PINNED_SPIS`]), nonces and
    /// messages, whose IKE SA keys derive from `skeyseed`; `fragmentation` as if both sides
    /// announced it. Also returns a second copy of the keys, with which a test or fuzz
    /// responder protects its `IKE_AUTH` responses. Nothing is random, so whatever a
    /// session built on it does with a response replays exactly.
    pub(crate) fn pinned(
        suite: IkeSuite,
        skeyseed: &[u8],
        fragmentation: bool,
    ) -> Result<(Self, IkeKeys), keys::KeyError> {
        let (spi_i, spi_r) = PINNED_SPIS;
        let (ni, nr) = ([0x3c; NONCE_LEN], [0x4d; NONCE_LEN]);
        let derive =
            || keys::derive_ike_keys(suite.prf, suite.cipher, skeyseed, &ni, &nr, &spi_i, &spi_r);
        let (keys, responder_keys) = (derive()?, derive()?);
        let message = |spi_r: [u8; 8], flags: u8, nonce: &[u8]| {
            let header = Header {
                spi_i,
                spi_r,
                exchange: exchange::IKE_SA_INIT,
                flags,
                message_id: 0,
            };
            wire::encode_message(&header, &[Payload::Nonce(nonce.to_vec())])
        };
        let done = Self {
            spi_i,
            spi_r,
            suite,
            ni: ni.to_vec(),
            nr: nr.to_vec(),
            request: message([0; 8], flags::INITIATOR, &ni),
            response: message(spi_r, flags::RESPONSE, &nr),
            keys,
            fragmentation,
        };
        Ok((done, responder_keys))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    GatewayAuth,
    Eap,
    Final,
    Done,
}

/// What an `IKE_AUTH` response leads to.
pub(crate) enum AuthStep {
    /// Not the response we wait for; keep waiting.
    Ignore,
    /// Send this next request.
    Send(Vec<u8>),
    /// The handshake finished.
    Done(Box<IkeSa>),
    /// The handshake failed.
    Failed(Failure),
}

/// How the client proves itself in one `IKE_AUTH`. A session has one method and no
/// fallback.
pub(crate) enum ClientAuth {
    /// EAP-MSCHAPv2 inside the exchange the gateway's certificate protects.
    Mschapv2(EapPeer),
    /// EAP-TLS inside it.
    EapTls(Box<Peer>),
    /// A pre-shared key, for both sides, and the address to identify as when the
    /// configuration names no identity.
    Psk(IkePresharedKey, IpAddr),
}

impl ClientAuth {
    /// EAP-MSCHAPv2 as `identity` with `password`, followed by `otp` when one was
    /// prompted.
    pub(crate) fn password(
        identity: &str,
        password: &SecretString,
        otp: Option<&SecretString>,
    ) -> Self {
        let code = otp.map_or("", |code| code.expose_secret());
        let password = password.expose_secret();
        // Sized up front, so no reallocation leaves a copy behind.
        let mut joined = String::with_capacity(password.len() + code.len());
        joined.push_str(password);
        joined.push_str(code);
        Self::Mschapv2(EapPeer::new(
            identity.to_owned(),
            SecretString::from(joined),
        ))
    }

    /// The method `config` names, with fresh state for one attempt.
    fn new(
        config: &IpsecConfig,
        interactive: &Interactive,
        local: IpAddr,
    ) -> Result<Self, VpnError> {
        if let Some(psk) = &config.psk {
            return Ok(Self::Psk(psk.clone(), local));
        }
        if let Some(auth) = &config.eap_tls {
            return PeerFactory::with_policy(auth.clone(), EAP_TLS_POLICY)
                .and_then(|factory| factory.start())
                .map(|peer| Self::EapTls(Box::new(peer)))
                .map_err(|e| {
                    VpnError::Config(format!("invalid IKEv2 EAP-TLS configuration: {e}"))
                });
        }
        let configured = config.eap_password.as_ref().map(|p| p.secret());
        let password = interactive.password.as_ref().or(configured.as_ref());
        let password = password.ok_or_else(|| {
            VpnError::Config("eap_password: none configured and none prompted".into())
        })?;
        Ok(Self::password(
            &config.eap_identity,
            password,
            interactive.otp.as_ref(),
        ))
    }
}

/// The `IKE_AUTH` exchanges.
pub(crate) struct AuthSession {
    init: InitDone,
    crypto: IkeSaCrypto,
    next_id: u32,
    idi: Identification,
    gateway_id: GatewayId,
    trust: GatewayTrust,
    now: UnixTime,
    client: ClientAuth,
    policy: SecurityPolicy,
    /// Told about each legacy mechanism when it is used.
    legacy: Option<LegacyReporter>,
    inbound_spi: [u8; 4],
    /// Ask for IPv6 beside IPv4.
    ipv6: bool,
    phase: Phase,
    idr: Option<Identification>,
    msk: Option<Msk>,
    /// Fragments of the awaited response, when fragmentation was negotiated; emptied
    /// with every new request.
    fragments: Option<Reassembly>,
    /// The transport-mode CHILD SA asked for instead of a tunnel, if any.
    #[cfg(feature = "l2tp")]
    transport: Option<crate::l2tp_policy::Offer>,
}

impl AuthSession {
    /// Starts `IKE_AUTH` for a completed `IKE_SA_INIT`, authenticating with `client`.
    pub(crate) fn new(
        init: InitDone,
        config: &IpsecConfig,
        trust: GatewayTrust,
        gateway_id: GatewayId,
        now: UnixTime,
        rng: &dyn SecureRandom,
        client: ClientAuth,
    ) -> Result<Self, VpnError> {
        let idi = match &client {
            ClientAuth::Psk(_, local) if config.eap_identity.is_empty() => {
                GatewayId::Ip(*local).idr()
            }
            ClientAuth::Psk(..) => client_id(&config.eap_identity)?,
            ClientAuth::Mschapv2(_) | ClientAuth::EapTls(_) => eap_id(&config.eap_identity)?,
        };
        let crypto = IkeSaCrypto::for_cipher(
            init.suite.cipher,
            (&init.keys.sk_ei, &init.keys.sk_ai),
            (&init.keys.sk_er, &init.keys.sk_ar),
        )
        .map_err(|e| VpnError::Engine(e.to_string()))?;
        let fragments = init.fragmentation.then(Reassembly::default);
        Ok(Self {
            fragments,
            init,
            crypto,
            next_id: 1,
            idi,
            gateway_id,
            trust,
            now,
            client,
            policy: config.policy(),
            legacy: None,
            inbound_spi: inbound_spi(rng)?,
            ipv6: config.ipv6,
            phase: Phase::GatewayAuth,
            idr: None,
            msk: None,
            #[cfg(feature = "l2tp")]
            transport: None,
        })
    }

    /// Asks for a transport-mode CHILD SA on UDP from `local` to the gateway's port 1701
    /// (RFC 3193) instead of a tunnel: no configuration request, no virtual address.
    /// Only before the first request.
    #[cfg(feature = "l2tp")]
    pub(crate) fn request_transport(
        &mut self,
        local: std::net::SocketAddrV4,
        gateway: Ipv4Addr,
        nat: Nat,
    ) -> Result<(), VpnError> {
        if self.phase != Phase::GatewayAuth || self.next_id != 1 {
            return Err(VpnError::Config(
                "L2TP/IPsec transport must be asked for first".into(),
            ));
        }
        let port = std::num::NonZeroU16::new(local.port())
            .ok_or_else(|| VpnError::Config("L2TP/IPsec local port 0".into()))?;
        let offer = crate::l2tp_policy::Offer::new(*local.ip(), gateway, port, self.inbound_spi)
            .map_err(|r| VpnError::Config(format!("L2TP/IPsec endpoints refused: {r:?}")))?;
        self.transport = Some(offer.translated(nat));
        Ok(())
    }

    /// Reports legacy mechanisms to `legacy` from now on.
    pub(crate) fn set_legacy_reporter(&mut self, legacy: Option<LegacyReporter>) {
        self.legacy = legacy;
    }

    fn report(&self, mechanism: LegacyMechanism) {
        if let Some(legacy) = &self.legacy {
            legacy.report(mechanism);
        }
    }

    fn seal(&mut self, payloads: &[Payload]) -> Result<Vec<u8>, Failure> {
        let header = Header {
            spi_i: self.init.spi_i,
            spi_r: self.init.spi_r,
            exchange: exchange::IKE_AUTH,
            flags: flags::INITIATOR,
            message_id: self.next_id,
        };
        let msg = self
            .crypto
            .seal(&header, payloads)
            .map_err(|e| Failure::Final(VpnError::Engine(e.to_string())))?;
        self.next_id += 1;
        if let Some(r) = &mut self.fragments {
            *r = Reassembly::default();
        }
        Ok(msg)
    }

    /// The shared identity prefix, before any child-specific payloads.
    fn identity_payloads(&self) -> Vec<Payload> {
        let mut payloads = vec![
            Payload::IdI(self.idi.clone()),
            Payload::IdR(self.gateway_id.idr()),
        ];
        if let ClientAuth::Psk(psk, _) = &self.client {
            // Whoever answered can test guesses of the key against this AUTH, whether or
            // not the connection ever comes up.
            self.report(LegacyMechanism::IkePresharedKey);
            payloads.push(self.shared_key_auth(psk.as_bytes()));
            return payloads;
        }
        // Not with a pre-shared key: its holders may share one identity, the default one
        // is a private address, and RFC 7296 §2.4 forbids the claim then. The gateway
        // would end another client's tunnel.
        payloads.push(Payload::Notify(Notify::new(
            notify::INITIAL_CONTACT,
            Vec::new(),
        )));
        if let Some(hashes) = self.trust.certreq_hashes() {
            payloads.push(Payload::CertReq {
                encoding: CERT_X509_SIGNATURE,
                data: hashes,
            });
        }
        payloads
    }

    /// Our shared-key AUTH: the key pad over the EAP MSK or the pre-shared key.
    fn shared_key_auth(&self, secret: &[u8]) -> Payload {
        let prf = self.init.suite.prf;
        let octets = auth::signed_octets(
            prf,
            &self.init.request,
            &self.init.nr,
            &self.init.keys.sk_pi,
            &self.idi,
        );
        Payload::Auth {
            method: METHOD_SHARED_KEY,
            data: auth::shared_key_auth(prf, secret, &octets).to_vec(),
        }
    }

    /// The first `IKE_AUTH` request: identities, configuration request and child SA
    /// proposal, without AUTH when EAP follows.
    pub(crate) fn first_request(&mut self) -> Result<Vec<u8>, Failure> {
        #[cfg(feature = "l2tp")]
        if let Some(offer) = &self.transport {
            let mut payloads = self.identity_payloads();
            payloads.extend(offer.payloads());
            return self.seal(&payloads);
        }
        let mut payloads = self.identity_payloads();
        payloads.extend(child_request(self.inbound_spi, self.ipv6));
        self.seal(&payloads)
    }

    /// Judges one received message.
    pub(crate) fn on_response(&mut self, msg: &[u8]) -> AuthStep {
        let Ok((h, first)) = Header::decode(msg) else {
            return AuthStep::Ignore;
        };
        let expected_id = self.next_id.wrapping_sub(1);
        if h.spi_i != self.init.spi_i
            || h.spi_r != self.init.spi_r
            || h.exchange != exchange::IKE_AUTH
            || !h.is_response()
            || h.message_id != expected_id
            || self.phase == Phase::Done
        {
            return AuthStep::Ignore;
        }
        // A message that fails the ICV is not from the peer holding our keys; drop it
        // and keep waiting, as for any forged datagram. So is a fragment, before it is
        // kept; a response is judged once its last fragment is in.
        let payloads = if first == wire::payload_type::SKF {
            let Some(fragments) = &mut self.fragments else {
                return AuthStep::Ignore;
            };
            let Ok((_, fragment)) = self.crypto.open_fragment(msg) else {
                return AuthStep::Ignore;
            };
            let Some((first_inner, chain)) = fragments.add(fragment) else {
                return AuthStep::Ignore;
            };
            match wire::decode_payloads(first_inner, &chain) {
                Ok(payloads) => payloads,
                Err(_) => return AuthStep::Ignore,
            }
        } else {
            let Ok((_, payloads)) = self.crypto.open(msg) else {
                return AuthStep::Ignore;
            };
            payloads
        };
        let result = match self.phase {
            Phase::GatewayAuth if matches!(self.client, ClientAuth::Psk(..)) => {
                self.on_psk_auth(payloads)
            }
            Phase::GatewayAuth => self.on_gateway_auth(&payloads),
            Phase::Eap => self.on_eap(&payloads),
            Phase::Final => self.on_final(payloads),
            Phase::Done => unreachable!("checked above"),
        };
        match result {
            Ok(step) => step,
            Err(f) => {
                self.phase = Phase::Done;
                AuthStep::Failed(f)
            }
        }
    }

    /// Whether the gateway's certificate and AUTH signature, or its proof of the
    /// pre-shared key, verified.
    pub(crate) fn gateway_authenticated(&self) -> bool {
        self.idr.is_some()
    }

    /// True while the next request is the MSCHAPv2 Response, whose answer a RADIUS
    /// backend may hold for a push approval.
    pub(crate) fn awaiting_verdict(&self) -> bool {
        matches!(&self.client, ClientAuth::Mschapv2(eap) if eap.awaiting_verdict())
    }

    /// The IKE SA as an INFORMATIONAL exchange needs it.
    fn sa_context(&mut self) -> SaContext<'_> {
        SaContext {
            spi_i: self.init.spi_i,
            spi_r: self.init.spi_r,
            crypto: &mut self.crypto,
            next_request_id: &mut self.next_id,
        }
    }

    fn error_notify(payloads: &[Payload]) -> Option<u16> {
        payloads.iter().find_map(|p| match p {
            Payload::Notify(n) if n.is_error() => Some(n.kind),
            _ => None,
        })
    }

    /// Both responder AUTH checks bind to the same IKE_SA_INIT transcript and IDr.
    pub(crate) fn responder_octets(&self, idr: &Identification) -> Vec<u8> {
        auth::signed_octets(
            self.init.suite.prf,
            &self.init.response,
            &self.init.ni,
            &self.init.keys.sk_pr,
            idr,
        )
    }

    /// The gateway proves itself: certificate chain, identity, then AUTH signature. No
    /// EAP data is produced before all three pass.
    fn on_gateway_auth(&mut self, payloads: &[Payload]) -> Result<AuthStep, Failure> {
        let pre = |e: VpnError| Failure::Unauthenticated(e);
        if let Some(kind) = Self::error_notify(payloads) {
            return Err(refused_unauthenticated(kind, self.ipv6));
        }
        let mut certs = Vec::new();
        let (mut idr, mut auth, mut eap) = (None, None, None);
        for p in payloads {
            match p {
                Payload::IdR(id) => idr = Some(id.clone()),
                Payload::Cert {
                    encoding: CERT_X509_SIGNATURE,
                    data,
                } => certs.push(data.clone()),
                Payload::Auth { method, data } => auth = Some((*method, data)),
                Payload::Eap(e) => eap = Some(e),
                _ => {}
            }
        }
        let Some(idr) = idr else {
            return Err(pre(rejected("gateway sent no IDr")));
        };
        let Some((method, data)) = auth else {
            return Err(pre(rejected(
                "gateway did not authenticate with a certificate (no AUTH payload)",
            )));
        };
        if certs.is_empty() {
            return Err(pre(rejected("gateway sent no certificate")));
        }
        let gateway: VerifiedGateway =
            verify_gateway(&self.trust, &certs, &self.gateway_id, &idr, self.now).map_err(|e| {
                // webpki's error text can echo certificate contents.
                let why = sanitize_text(e.to_string().as_bytes(), MAX_TEXT);
                pre(rejected(format!("gateway certificate: {why}")))
            })?;
        let octets = self.responder_octets(&idr);
        gateway
            .verify_auth(
                method,
                data,
                &octets,
                self.policy.allows(LegacyMechanism::IkeRsaSha1Auth),
            )
            .map_err(|e| pre(rejected(format!("gateway AUTH: {e}"))))?;
        if method == AUTH_RSA_SHA1 {
            self.report(LegacyMechanism::IkeRsaSha1Auth);
        }
        // The gateway is authenticated from here on.
        self.idr = Some(idr);
        let Some(eap) = eap else {
            return Err(Failure::Final(rejected("gateway did not start EAP")));
        };
        self.phase = Phase::Eap;
        self.eap_round(eap)
    }

    fn eap_round(&mut self, eap: &[u8]) -> Result<AuthStep, Failure> {
        let step = match &mut self.client {
            ClientAuth::Mschapv2(peer) => peer.handle(eap),
            ClientAuth::EapTls(peer) => tls_round(peer, eap),
            ClientAuth::Psk(..) => Err(EapError::Unexpected("no EAP method is configured")),
        };
        match step {
            Ok(EapStep::Respond(reply)) => Ok(AuthStep::Send(self.seal(&[Payload::Eap(reply)])?)),
            Ok(EapStep::Success(msk)) => {
                let ours = self.shared_key_auth(msk.as_bytes());
                self.msk = Some(msk);
                self.phase = Phase::Final;
                Ok(AuthStep::Send(self.seal(&[ours])?))
            }
            Err(EapError::Rng) => Err(Failure::Final(VpnError::Engine(
                "EAP: random generator failed".into(),
            ))),
            Err(e) => Err(Failure::Final(rejected(format!("EAP: {e}")))),
        }
    }

    fn on_eap(&mut self, payloads: &[Payload]) -> Result<AuthStep, Failure> {
        if let Some(kind) = Self::error_notify(payloads) {
            return Err(Failure::Final(rejected(refusal(kind, self.ipv6))));
        }
        match payloads.iter().find_map(|p| {
            if let Payload::Eap(e) = p {
                Some(e)
            } else {
                None
            }
        }) {
            Some(eap) => self.eap_round(eap),
            None => Err(Failure::Final(rejected(
                "EAP exchange ended without an EAP payload",
            ))),
        }
    }

    /// The gateway's proof of the pre-shared key, over an IDr that names the configured
    /// gateway, then the configuration and child SA. A gateway that answers with a
    /// certificate instead is refused: the connection has one method.
    fn on_psk_auth(&mut self, payloads: Vec<Payload>) -> Result<AuthStep, Failure> {
        let pre = |what: String| Failure::Unauthenticated(rejected(what));
        let ClientAuth::Psk(psk, _) = &self.client else {
            return Err(Failure::Final(VpnError::Engine("no pre-shared key".into())));
        };
        let (mut idr, mut received) = (None, None);
        for p in &payloads {
            match p {
                Payload::IdR(id) => idr = Some(id.clone()),
                Payload::Auth {
                    method: METHOD_SHARED_KEY,
                    data,
                } => received = Some(data),
                _ => {}
            }
        }
        let (Some(idr), Some(received)) = (idr, received) else {
            return Err(match Self::error_notify(&payloads) {
                Some(kind) => refused_unauthenticated(kind, self.ipv6),
                None => pre("gateway did not authenticate with the pre-shared key".into()),
            });
        };
        if !self.gateway_id.matches(&idr) {
            return Err(pre(
                "gateway IDr does not match the configured gateway".into()
            ));
        }
        let octets = self.responder_octets(&idr);
        let prf = self.init.suite.prf;
        if !auth::shared_key_auth_matches(prf, psk.as_bytes(), &octets, received) {
            return Err(pre(
                "gateway AUTH with the pre-shared key does not verify".into()
            ));
        }
        // The gateway is authenticated from here on.
        self.idr = Some(idr);
        self.accept_child(payloads)
    }

    /// The gateway's MSK-based AUTH, then the configuration and child SA. Nothing in the
    /// response is used before that AUTH verifies.
    fn on_final(&mut self, payloads: Vec<Payload>) -> Result<AuthStep, Failure> {
        let fail = |what: String| Failure::Final(rejected(what));
        if let Some(kind) = Self::error_notify(&payloads) {
            return Err(fail(refusal(kind, self.ipv6)));
        }
        let (Some(msk), Some(idr)) = (&self.msk, &self.idr) else {
            return Err(Failure::Final(VpnError::Engine(
                "final IKE_AUTH response out of order".into(),
            )));
        };
        let prf = self.init.suite.prf;
        let Some(received) = payloads.iter().find_map(|p| match p {
            Payload::Auth {
                method: METHOD_SHARED_KEY,
                data,
            } => Some(data),
            _ => None,
        }) else {
            return Err(fail(
                "final IKE_AUTH response lacks the gateway's AUTH".into(),
            ));
        };
        let octets = self.responder_octets(idr);
        if !auth::shared_key_auth_matches(prf, msk.as_bytes(), &octets, received) {
            return Err(fail("gateway AUTH after EAP does not verify".into()));
        }
        self.accept_child(payloads)
    }

    /// The configuration and child SA of a response whose gateway AUTH verified.
    fn accept_child(&mut self, payloads: Vec<Payload>) -> Result<AuthStep, Failure> {
        let fail = |what: String| Failure::Final(rejected(what));
        if let Some(kind) = Self::error_notify(&payloads) {
            return Err(fail(refusal(kind, self.ipv6)));
        }
        #[cfg(feature = "l2tp")]
        if let Some(offer) = &self.transport {
            let agreed = offer
                .accept(&payloads)
                .map_err(|r| fail(format!("L2TP/IPsec child: {r:?}")))?;
            let auth_lifetime = payloads.iter().find_map(|p| match p {
                Payload::Notify(n) if n.kind == notify::AUTH_LIFETIME => {
                    parse_auth_lifetime(&n.data)
                }
                _ => None,
            });
            let tunnel = TunnelParams {
                address: *agreed.local.ip(),
                address6: None,
                dns: Vec::new(),
                routes: vec![crate::l2tp_policy::selector(agreed.peer)],
                local_selectors: vec![crate::l2tp_policy::selector(agreed.local)],
                subnets: Vec::new(),
                subnets6: Vec::new(),
            };
            return self.finish(agreed.esp, tunnel, auth_lifetime);
        }
        let (mut cp, mut sa, mut tsi, mut tsr) = (None, None, None, None);
        let mut auth_lifetime = None;
        for p in payloads {
            match p {
                Payload::Notify(n) if n.kind == notify::AUTH_LIFETIME => {
                    auth_lifetime = parse_auth_lifetime(&n.data);
                }
                Payload::Cp(c) if c.cfg_type == cfg::REPLY => cp = Some(c),
                Payload::Sa(s) => sa = Some(s),
                Payload::TsI(t) => tsi = Some(t),
                Payload::TsR(t) => tsr = Some(t),
                _ => {}
            }
        }
        let tunnel = tunnel_params(cp, tsi, tsr, self.ipv6).map_err(fail)?;
        let esp = proposal::select_esp(sa.as_deref().unwrap_or_default())
            .map_err(|e| fail(format!("child SA: {e}")))?;
        self.finish(esp, tunnel, auth_lifetime)
    }

    /// Hands over the established IKE SA with the CHILD SA the final response chose.
    fn finish(
        &mut self,
        esp: proposal::EspSuite,
        tunnel: TunnelParams,
        auth_lifetime: Option<Duration>,
    ) -> Result<AuthStep, Failure> {
        let prf = self.init.suite.prf;
        let keys = keys::derive_child_keys(
            prf,
            esp.cipher,
            &self.init.keys.sk_d,
            None,
            &self.init.ni,
            &self.init.nr,
        )
        .map_err(|e| Failure::Final(VpnError::Engine(e.to_string())))?;
        self.phase = Phase::Done;
        let crypto = std::mem::replace(
            &mut self.crypto,
            IkeSaCrypto::new(&[0; 20], &[0; 20])
                .map_err(|e| Failure::Final(VpnError::Engine(e.to_string())))?,
        );
        Ok(AuthStep::Done(Box::new(IkeSa {
            spi_i: self.init.spi_i,
            spi_r: self.init.spi_r,
            crypto,
            next_request_id: self.next_id,
            next_peer_request_id: 0,
            suite: self.init.suite,
            original_initiator: true,
            sk_d: std::mem::take(&mut self.init.keys.sk_d),
            child: ChildSa {
                inbound_spi: self.inbound_spi,
                outbound_spi: esp.peer_spi,
                cipher: esp.cipher,
                keys,
                role: Role::Initiator,
            },
            tunnel,
            auth_lifetime,
            #[cfg(feature = "l2tp")]
            nat: self
                .transport
                .as_ref()
                .map(crate::l2tp_policy::Offer::nat)
                .unwrap_or_default(),
            stats: HandshakeStats::default(),
        })))
    }
}

/// One EAP-TLS packet, in the terms of the EAP-MSCHAPv2 peer.
fn tls_round(peer: &mut Peer, eap: &[u8]) -> Result<EapStep, EapError> {
    if eap.first() == Some(&4) {
        return Err(EapError::Failure("EAP-Failure".into()));
    }
    match peer.step(eap) {
        Ok(Action::Reply(reply)) => Ok(EapStep::Respond(reply)),
        Ok(Action::Authenticated(msk)) => Ok(EapStep::Success(Msk::new(msk))),
        // rustls's text can echo certificate contents.
        Err(e) => Err(EapError::Tls(sanitize_text(
            e.to_string().as_bytes(),
            MAX_TEXT,
        ))),
    }
}

/// The configuration request and the CHILD SA offer of a tunnel: every IPv4 address, port
/// and protocol, and with `ipv6` every IPv6 one beside them (RFC 7296 §2.9, §3.15.1).
fn child_request(inbound_spi: [u8; 4], ipv6: bool) -> [Payload; 4] {
    let any = |start: IpAddr, end: IpAddr| TrafficSelector {
        ip_protocol: 0,
        start_port: 0,
        end_port: 65535,
        start,
        end,
    };
    let mut attributes = vec![
        cfg::INTERNAL_IP4_ADDRESS,
        cfg::INTERNAL_IP4_NETMASK,
        cfg::INTERNAL_IP4_DNS,
        cfg::INTERNAL_IP4_SUBNET,
    ];
    let mut selectors = vec![any(
        Ipv4Addr::UNSPECIFIED.into(),
        Ipv4Addr::BROADCAST.into(),
    )];
    if ipv6 {
        attributes.extend([
            cfg::INTERNAL_IP6_ADDRESS,
            cfg::INTERNAL_IP6_DNS,
            cfg::INTERNAL_IP6_SUBNET,
        ]);
        let last = Ipv6Addr::from(u128::MAX);
        selectors.push(any(Ipv6Addr::UNSPECIFIED.into(), last.into()));
    }
    [
        Payload::Cp(Configuration {
            cfg_type: cfg::REQUEST,
            attributes: attributes.into_iter().map(|a| (a, Vec::new())).collect(),
        }),
        Payload::Sa(proposal::esp_offer(inbound_spi)),
        Payload::TsI(selectors.clone()),
        Payload::TsR(selectors),
    ]
}

/// Address (required), DNS and routes from the final response; TSi must cover the address.
/// With `ipv6` also an IPv6 address, if the gateway assigned one and did not narrow TSi to
/// IPv4 only; without it, everything about IPv6 is ignored.
fn tunnel_params(
    cp: Option<Configuration>,
    tsi: Option<Vec<TrafficSelector>>,
    tsr: Option<Vec<TrafficSelector>>,
    ipv6: bool,
) -> Result<TunnelParams, String> {
    let cp = cp.ok_or("gateway sent no configuration reply")?;
    let mut address = None;
    let mut address6 = None;
    let mut netmask = None;
    let mut dns = Vec::new();
    let mut subnets = Vec::new();
    let mut subnets6 = Vec::new();
    let v6 = |b: &[u8]| Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).expect("16 bytes"));
    let v4 = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
    for (kind, value) in &cp.attributes {
        match (*kind, value.len()) {
            (cfg::INTERNAL_IP4_ADDRESS, 4) if address.is_none() => address = Some(v4(value)),
            (cfg::INTERNAL_IP4_NETMASK, 4) if netmask.is_none() => netmask = Some(v4(value)),
            (cfg::INTERNAL_IP4_DNS, 4) => dns.push(IpAddr::V4(v4(value))),
            // A non-contiguous mask names no network; it is skipped, not guessed at.
            (cfg::INTERNAL_IP4_SUBNET, 8) => {
                if let Ok(net) = Ipv4Net::with_netmask(v4(&value[..4]), v4(&value[4..])) {
                    subnets.push(net.trunc());
                }
            }
            // An address and the prefix length of its network, which nothing here needs.
            (cfg::INTERNAL_IP6_ADDRESS, 17) if ipv6 && address6.is_none() => {
                address6 = Some(v6(value));
            }
            (cfg::INTERNAL_IP6_DNS, 16) if ipv6 => dns.push(IpAddr::V6(v6(value))),
            (cfg::INTERNAL_IP6_SUBNET, 17) if ipv6 => {
                if let Ok(net) = Ipv6Net::new(v6(value), value[16]) {
                    subnets6.push(net.trunc());
                }
            }
            _ => {}
        }
    }
    let address = address.ok_or("gateway assigned no IPv4 address")?;
    if address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_loopback()
    {
        return Err(format!("gateway assigned an unusable address {address}"));
    }
    if let Some(address) = address6.filter(|a| !is_tunnel_unicast_v6(*a)) {
        return Err(format!("gateway assigned an unusable address {address}"));
    }
    let tsi = tsi.ok_or("gateway sent no TSi")?;
    // RFC 7296 §2.9: the gateway may narrow the offer to one family.
    if tsi.iter().all(|ts| ts.start.is_ipv4()) {
        address6 = None;
    }
    for assigned in [Some(IpAddr::V4(address)), address6.map(IpAddr::V6)]
        .into_iter()
        .flatten()
    {
        // Addresses of one family compare by value; the two of a selector share theirs.
        let covers = tsi.iter().any(|ts| {
            ts.start.is_ipv4() == assigned.is_ipv4() && ts.start <= assigned && assigned <= ts.end
        });
        if !covers {
            return Err(format!(
                "TSi does not contain the assigned address {assigned}"
            ));
        }
    }
    let routes = tsr.ok_or("gateway sent no TSr")?;
    let local_selectors = tsi;
    // A netmask describes the network the assigned address sits in, not what the
    // gateway protects; narrowing a full tunnel to the address pool would break it. It is
    // requested for gateways that expect the attribute, and otherwise unused.
    let _ = netmask;
    Ok(TunnelParams {
        address,
        address6,
        dns,
        routes,
        local_selectors,
        subnets,
        subnets6,
    })
}

/// The lifetime an `AUTH_LIFETIME` notify carries: four bytes of seconds. A malformed one
/// is ignored.
pub(crate) fn parse_auth_lifetime(data: &[u8]) -> Option<Duration> {
    let secs = <[u8; 4]>::try_from(data).ok().map(u32::from_be_bytes)?;
    Some(Duration::from_secs(u64::from(secs)))
}

/// What the engine adds to a handshake for interactive authentication.
#[derive(Default)]
pub(crate) struct Interactive {
    /// The password prompted for this attempt; `None` uses the configured one.
    pub(crate) password: Option<SecretString>,
    /// The one-time code to append to the password, prompted for this attempt.
    pub(crate) otp: Option<SecretString>,
    /// Where the pending-push notice goes.
    pub(crate) events: Option<mpsc::Sender<SessionEvent>>,
    /// Told about each legacy mechanism the handshake uses.
    pub(crate) legacy: Option<LegacyReporter>,
}

/// Runs the handshake with `gateway` (the address `ex` is connected to) until it
/// succeeds, fails finally, or runs out of attempts or time.
pub(crate) async fn establish(
    config: &IpsecConfig,
    ex: &Exchanger,
    gateway: SocketAddr,
    now: impl Fn() -> UnixTime,
) -> Result<IkeSa, VpnError> {
    establish_with(config, ex, gateway, now, Interactive::default()).await
}

/// [`establish`] with an appended one-time code and push notices.
///
/// The round that waits on the gateway's answer to the MSCHAPv2 Response may be held by
/// a RADIUS backend for a push approval. With `config.push_wait`, the deadline moves by
/// that much for the round, and a notice goes out after [`PUSH_NOTICE_AFTER`]. A
/// timeout in that round is `Rejected` either way: the password, and any push or
/// one-time code, was used, so a retry would ask the user again.
pub(crate) async fn establish_with(
    config: &IpsecConfig,
    ex: &Exchanger,
    gateway: SocketAddr,
    now: impl Fn() -> UnixTime,
    interactive: Interactive,
) -> Result<IkeSa, VpnError> {
    establish_child(config, ex, gateway, now, interactive, ChildRequest::Tunnel).await
}

/// The CHILD SA the handshake asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildRequest {
    /// A tunnel with a virtual address from the configuration reply.
    Tunnel,
    /// Transport mode for UDP from this local port to the gateway's port 1701, between
    /// the IKE addresses, translated or not.
    #[cfg(feature = "l2tp")]
    Transport { local_port: std::num::NonZeroU16 },
}

/// [`establish_with`] for the CHILD SA `child`.
pub(crate) async fn establish_child(
    config: &IpsecConfig,
    ex: &Exchanger,
    gateway: SocketAddr,
    now: impl Fn() -> UnixTime,
    interactive: Interactive,
    #[cfg_attr(not(feature = "l2tp"), allow(unused_variables))] child: ChildRequest,
) -> Result<IkeSa, VpnError> {
    let rng = SystemRandom::new();
    let trust = match config.psk {
        // Nothing is verified against a certificate; see `on_psk_auth`.
        Some(_) => GatewayTrust::none(),
        None => GatewayTrust::from_pem(&config.ca_pem)
            .map_err(|e| VpnError::Config(format!("ca: {e}")))?,
    };
    let gateway_id = GatewayId::parse(&config.gateway_id)
        .map_err(|e| VpnError::Config(format!("gateway_id: {e}")))?;
    let budget = ex.deadline().saturating_duration_since(Instant::now());
    let mut last: Option<VpnError> = None;
    // What refused a try for good, and how many tries ended that way.
    let (mut refusal, mut refused) = (None, 0);
    for attempt in 1..=MAX_ATTEMPTS {
        let mut init = InitExchange::new(gateway, &rng)?;
        let mut note: Option<String> = None;
        let reply = loop {
            let request = init.request().to_vec();
            let got = ex
                .round_trip(&request, |m| match init.on_message(m, &rng) {
                    InitEvent::Reply(r) => Verdict::Done(Ok(Some(r))),
                    InitEvent::Resend => Verdict::Done(Ok(None)),
                    InitEvent::Failed(e) => Verdict::Done(Err(e)),
                    InitEvent::Ignore(why) => {
                        if let Some(w) = why {
                            note = Some(w);
                        }
                        Verdict::Ignore
                    }
                })
                .await;
            match got {
                Ok(Ok(Some(reply))) => break reply,
                Ok(Ok(None)) => continue,
                Ok(Err(e)) => return Err(e),
                // A gateway may answer no more tries, as strongSwan with five half-open IKE
                // SAs. The reason of the earlier ones must not get lost in a timeout.
                Err(ExchangeError::Timeout) if refusal.is_some() => {
                    return Err(unproven(None, refusal, refused));
                }
                // Unauthenticated, so only reported once the genuine reply did not come;
                // retryable, since the gateway's proposal may change.
                Err(ExchangeError::Timeout) if note.as_deref() == Some(MODP_NOTE) => {
                    return Err(VpnError::Handshake(MODP_NOTE.into()));
                }
                Err(e) => {
                    return Err(exchange_failure(
                        e,
                        note.or_else(|| last.as_ref().map(ToString::to_string)),
                        budget,
                    ));
                }
            }
        };
        let stats = init.stats(attempt);
        #[cfg(feature = "l2tp")]
        let nat = match child {
            ChildRequest::Transport { .. } => {
                let Some(nat) = init.translation(&reply, ex.local_addr()?, gateway) else {
                    // Unauthenticated: a forged reply must not end the session, so restart;
                    // a gateway without it fails every attempt the same way.
                    tracing::debug!("gateway sent no NAT detection; restarting");
                    last = Some(VpnError::Unsupported("L2TP/IPsec without NAT detection"));
                    continue;
                };
                nat
            }
            ChildRequest::Tunnel => Nat::default(),
        };
        let done = match init.complete(reply) {
            Ok(d) => d,
            Err(Failure::Unauthenticated(e)) => {
                last = Some(e);
                continue;
            }
            Err(Failure::Final(e)) => return Err(e),
        };
        let mut session = AuthSession::new(
            done,
            config,
            trust.clone(),
            gateway_id.clone(),
            now(),
            &rng,
            ClientAuth::new(config, &interactive, ex.local_addr()?.ip())?,
        )?;
        session.set_legacy_reporter(interactive.legacy.clone());
        #[cfg(feature = "l2tp")]
        if let ChildRequest::Transport { local_port } = child {
            let (SocketAddr::V4(local), SocketAddr::V4(gw)) = (ex.local_addr()?, gateway) else {
                return Err(VpnError::Unsupported("L2TP/IPsec requires IPv4"));
            };
            let selectors = (*local.ip(), *gw.ip());
            // Unit tests only: a listed scripted gateway on loopback gets fixed
            // selectors, which the transport policy accepts; every other gateway keeps
            // the real addresses.
            #[cfg(test)]
            let selectors = tests::l2tp_peer::transport_selectors(gateway).unwrap_or(selectors);
            let (local_ip, gw_ip) = selectors;
            let local = std::net::SocketAddrV4::new(local_ip, local_port.get());
            session.request_transport(local, gw_ip, nat)?;
        }
        let mut request = match session.first_request() {
            Ok(r) => r,
            Err(Failure::Final(e) | Failure::Unauthenticated(e)) => return Err(e),
        };
        let mut extended = false;
        loop {
            let verdict_round = session.awaiting_verdict();
            let push_wait = config.push_wait.filter(|_| verdict_round);
            if let Some(wait) = push_wait
                && !extended
            {
                ex.extend_deadline(wait);
                extended = true;
            }
            let until = if session.gateway_authenticated() {
                ex.deadline()
            } else {
                (Instant::now() + FIRST_AUTH_WAIT).min(ex.deadline())
            };
            let round = ex.round_trip_until(&request, until, |m| match session.on_response(m) {
                AuthStep::Ignore => Verdict::Ignore,
                other => Verdict::Done(other),
            });
            let step = match (push_wait, &interactive.events) {
                (Some(_), Some(events)) => {
                    tokio::pin!(round);
                    tokio::select! {
                        r = &mut round => r,
                        _ = tokio::time::sleep(PUSH_NOTICE_AFTER) => {
                            let _ = events.try_send(SessionEvent::PushPending {
                                message: "waiting for the sign-in approval".into(),
                            });
                            round.await
                        }
                    }
                }
                _ => round.await,
            };
            match step {
                Ok(AuthStep::Send(next)) => request = next,
                Ok(AuthStep::Done(mut sa)) => {
                    sa.stats = stats;
                    return Ok(*sa);
                }
                Ok(AuthStep::Failed(Failure::Unauthenticated(e))) => {
                    tracing::debug!(error = %e, "IKE_AUTH failed before the gateway authenticated; restarting");
                    match e {
                        VpnError::Rejected(why) => {
                            refused += 1;
                            last = None;
                            refusal = Some(why);
                        }
                        e => last = Some(e),
                    }
                    break;
                }
                Ok(AuthStep::Failed(Failure::Final(e))) => {
                    if session.gateway_authenticated() {
                        delete_after_failure(ex, &mut session).await;
                    }
                    return Err(e);
                }
                Ok(AuthStep::Ignore) => unreachable!("ignored messages keep the exchange waiting"),
                Err(ExchangeError::Timeout) if verdict_round => {
                    // The connect deadline has passed, but the gateway holds an
                    // authenticated SA and lease for us: DELETE gets its own short wait.
                    delete_until(ex, &mut session, Instant::now() + DELETE_WAIT).await;
                    // Another try would push again or spend another code. A password alone
                    // costs nothing, and the network may just have failed.
                    if config.push_wait.is_none() && config.otp == vpn_core::OtpMode::None {
                        return Err(VpnError::Handshake(
                            "gateway did not answer the password in time (if it waits for a \
                             push approval, set push_wait)"
                                .into(),
                        ));
                    }
                    return Err(rejected(
                        "gateway did not answer the password in time (a push approval or \
                         one-time code may have been refused or ignored); not retrying",
                    ));
                }
                Err(ExchangeError::Timeout) if !session.gateway_authenticated() => {
                    tracing::debug!("no authenticated IKE_AUTH response; restarting");
                    last = Some(VpnError::Handshake(
                        "gateway did not answer IKE_AUTH".into(),
                    ));
                    break;
                }
                Err(e) => {
                    let note = Some("gateway stopped answering during IKE_AUTH".to_owned());
                    return Err(exchange_failure(e, note, budget));
                }
            }
        }
    }
    Err(unproven(last, refusal, refused))
}

/// The error of a handshake whose tries all failed before the gateway authenticated, so an
/// on-path attacker could have forged each failure. Two refused tries are a failed
/// authentication, whatever happened to the third, and the session's rules decide whether
/// it retries. After a single one it may. `last` is the end of the last try, if no refusal.
fn unproven(last: Option<VpnError>, refusal: Option<String>, refused: usize) -> VpnError {
    let why = refusal.map(|why| format!("{why} (before the gateway authenticated)"));
    match (why, last) {
        (Some(why), _) if refused > 1 => VpnError::AuthenticationFailed(why),
        (Some(why), Some(VpnError::Handshake(last))) => {
            VpnError::Handshake(format!("{last}; an earlier try: {why}"))
        }
        (_, Some(e)) => e,
        (Some(why), None) => VpnError::Handshake(why),
        (None, None) => VpnError::Handshake("IKEv2 handshake failed".into()),
    }
}

/// After the gateway authenticated, a failure leaves an IKE SA on the gateway (RFC 7296
/// §1.2); a session that will not retry must not leave it, its CHILD SA and the virtual
/// address behind. Best effort: the outcome only goes to the debug log.
async fn delete_after_failure(ex: &Exchanger, session: &mut AuthSession) {
    delete_until(
        ex,
        session,
        (Instant::now() + DELETE_WAIT).min(ex.deadline()),
    )
    .await;
}

/// Sends a DELETE of the IKE SA and waits for its answer until `until`.
async fn delete_until(ex: &Exchanger, session: &mut AuthSession, until: Instant) {
    let delete = [Payload::Delete(Delete {
        protocol: protocol::IKE,
        spis: vec![],
    })];
    match informational(ex, session.sa_context(), &delete, until).await {
        Ok(_) => tracing::debug!("deleted the IKE SA after the failed handshake"),
        Err(e) => {
            tracing::debug!(error = %e, "DELETE after the failed handshake was not acknowledged")
        }
    }
}

fn exchange_failure(e: ExchangeError, note: Option<String>, budget: Duration) -> VpnError {
    match e {
        ExchangeError::Io(e) => VpnError::Engine(format!("ike socket: {e}")),
        ExchangeError::Sk(e) => VpnError::Engine(format!("ike protection: {e}")),
        ExchangeError::Timeout => {
            if let Some(n) = note {
                let last = sanitize_text(n.as_bytes(), MAX_TEXT);
                tracing::debug!(last = %last, "IKEv2 handshake timed out");
            }
            VpnError::Timeout {
                operation: "ikev2 handshake",
                after: budget,
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(all(test, feature = "l2tp-eap-tls"))]
use vpn_l2tp::{EapTls, Gateway};
#[cfg(all(test, feature = "l2tp-eap-tls"))]
#[path = "../../vpn-l2tp/tests/common/eap_tls.rs"]
mod ppp_peer;

// Private transport opt-in; never selected by the regular socket driver.
#[cfg(any(test, feature = "testing", feature = "l2tp-transport"))]
mod transport;

#[cfg(feature = "l2tp-lab")]
pub use transport::{L2tpLabControl, L2tpLabEngine};
