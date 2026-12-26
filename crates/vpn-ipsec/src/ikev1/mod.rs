//! IKEv1 for L2TP/IPsec gateways that speak nothing newer (experimental, legacy opt-in):
//! main mode with a pre-shared key, and quick mode for one UDP-encapsulated transport-mode
//! ESP SA pair (RFC 2407 to 2409, RFC 3947, RFC 3948, RFC 3706).
//!
//! IKEv1 itself is the legacy mechanism; its algorithms are not. The offer is AES-CBC with
//! HMAC-SHA2 and ECP-256, ECP-384 or MODP-2048 for IKE, and AES-GCM or AES-CBC with
//! HMAC-SHA2 for ESP. DES, 3DES, MD5, SHA-1, the smaller MODP groups, aggressive mode and
//! XAuth do not exist here, so no gateway can ask for them.

mod dh;
pub(crate) mod driver;
#[cfg(any(test, feature = "testing"))]
pub(crate) mod fuzz;
mod phase1;
mod phase2;
mod wire;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use ring::rand::SystemRandom;
use tokio::time::Instant;
use vpn_core::{LegacyMechanism, LegacyReporter, VpnError};

use self::phase1::{IsakmpSa, MainMode, Parties, Step};
use self::phase2::{Agreement, Answer, Flow, Offer};
use self::wire::{exchange, payload};
use crate::config::{IpsecConfig, client_id};
use crate::exchange::{ExchangeError, Exchanger, Verdict};
use crate::l2tp_policy::Nat;
use crate::verifier::GatewayId;
use crate::wire::{Identification, id_type};

/// The IPsec ESP protocol id (RFC 2407 §4.4.1).
const PROTO_ESP: u8 = 3;
/// The L2TP port of the gateway.
const L2TP_PORT: u16 = 1701;

/// The SA lifetimes we propose. A gateway may shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lifetimes {
    pub(crate) isakmp: Duration,
    pub(crate) esp: Duration,
}

impl Default for Lifetimes {
    /// An hour each: short enough that no usual gateway expires an SA before we replace it.
    fn default() -> Self {
        Self {
            isakmp: Duration::from_secs(3600),
            esp: Duration::from_secs(3600),
        }
    }
}

/// What a gateway's error notify says.
fn notify_name(kind: u16) -> String {
    match kind {
        phase1::notify::NO_PROPOSAL_CHOSEN => "NO-PROPOSAL-CHOSEN".into(),
        16 => "PAYLOAD-MALFORMED".into(),
        18 => "INVALID-ID-INFORMATION".into(),
        23 => "INVALID-HASH-INFORMATION".into(),
        24 => "AUTHENTICATION-FAILED".into(),
        other => format!("notify {other}"),
    }
}

/// An identity as text fit for an error: the gateway chose it.
fn describe(id: &Identification) -> String {
    match (id.id_type, id.data.as_slice()) {
        (id_type::IPV4_ADDR, &[a, b, c, d]) => Ipv4Addr::new(a, b, c, d).to_string(),
        (id_type::FQDN | id_type::RFC822_ADDR, text) => {
            format!("{:?}", vpn_core::sanitize_text(text, 64))
        }
        (other, _) => format!("an identity of type {other}"),
    }
}

/// An established ISAKMP SA and its first ESP SA pair.
pub(crate) struct Established {
    sa: IsakmpSa,
    since: Instant,
    agreement: Agreement,
    parties: Parties,
    flow: Flow,
    last: Repeatable,
}

/// The final message of our quick mode, sent again when the gateway repeats its answer.
struct Repeatable {
    message_id: u32,
    answer: Vec<u8>,
    reply: Vec<u8>,
}

impl Established {
    pub(crate) fn nat(&self) -> Nat {
        self.flow.nat
    }
}

fn exchange_error(what: &str, note: Option<String>, e: ExchangeError) -> VpnError {
    match e {
        ExchangeError::Timeout => VpnError::Handshake(match note {
            Some(note) => format!("IKEv1 {what}: {note}"),
            None => format!("IKEv1 {what}: gateway did not answer"),
        }),
        ExchangeError::Io(e) => VpnError::Io(e),
        ExchangeError::Sk(e) => VpnError::Engine(e.to_string()),
    }
}

/// The parties of a main mode for `config`; without an identity we name our own address.
fn parties(
    config: &IpsecConfig,
    ex: &Exchanger,
    lifetimes: Lifetimes,
) -> Result<Parties, VpnError> {
    let psk = config
        .psk
        .clone()
        .ok_or_else(|| VpnError::Config("IKEv1 needs a pre-shared key".into()))?;
    let (local, gateway) = (ex.local_addr()?, ex.peer_addr()?);
    let idi = if config.eap_identity.is_empty() {
        GatewayId::Ip(local.ip()).idr()
    } else {
        client_id(&config.eap_identity)?
    };
    Ok(Parties {
        psk,
        idi,
        gateway_id: GatewayId::parse(&config.gateway_id)
            .map_err(|e| VpnError::Config(format!("gateway_id: {e}")))?,
        local,
        gateway,
        lifetimes,
    })
}

fn v4(addr: SocketAddr, port: u16) -> Result<SocketAddrV4, VpnError> {
    match addr.ip() {
        IpAddr::V4(ip) => Ok(SocketAddrV4::new(ip, port)),
        IpAddr::V6(_) => Err(VpnError::Unsupported("L2TP/IPsec with IKEv1 over IPv6")),
    }
}

/// Runs main mode and then quick mode for UDP between `local_port` and the gateway's port
/// 1701, until both are done or the exchanger's deadline passes.
pub(crate) async fn establish(
    config: &IpsecConfig,
    ex: &Exchanger,
    local_port: u16,
    lifetimes: Lifetimes,
    legacy: &LegacyReporter,
) -> Result<Established, VpnError> {
    let rng = SystemRandom::new();
    let parties = parties(config, ex, lifetimes)?;
    let (local, remote) = (
        v4(parties.local, local_port)?,
        v4(parties.gateway, L2TP_PORT)?,
    );
    let mut sa = main_mode(ex, parties.clone(), &rng, legacy).await?;
    tracing::debug!(sa = ?sa, "ikev1 main mode completed");
    let since = Instant::now();
    let flow = Flow {
        local,
        remote,
        nat: sa.nat,
    };
    match quick_mode(ex, &mut sa, flow, lifetimes.esp, &rng).await {
        Ok((agreement, last)) => Ok(Established {
            sa,
            since,
            agreement,
            parties,
            flow,
            last,
        }),
        Err(e) => {
            // The gateway holds an ISAKMP SA for us.
            if let Ok((_, message)) = sa.informational(sa.delete(None), &rng) {
                let _ = ex.try_send(&message);
            }
            Err(e)
        }
    }
}

async fn main_mode(
    ex: &Exchanger,
    parties: Parties,
    rng: &SystemRandom,
    legacy: &LegacyReporter,
) -> Result<IsakmpSa, VpnError> {
    legacy.report(LegacyMechanism::IkeV1);
    let mut mode = MainMode::new(parties, rng)?;
    let mut note = None;
    loop {
        let request = mode.request().to_vec();
        if mode.awaiting_proof() {
            // Whoever answered can test guesses of the key against this message.
            legacy.report(LegacyMechanism::IkePresharedKey);
        }
        let answer = ex
            .round_trip(&request, |msg| match mode.on_message(msg, rng) {
                Step::Ignore(why) => {
                    note = why.or(note.take());
                    Verdict::Ignore
                }
                step => Verdict::Done(step),
            })
            .await;
        match answer {
            Ok(Step::Done(sa)) => return Ok(*sa),
            Ok(Step::Failed(e)) => return Err(e),
            Ok(_) => note = None,
            Err(e) => {
                // A gateway with another key cannot read our proof and mostly stays silent.
                if note.is_none() && mode.awaiting_proof() {
                    note = Some(
                        "gateway did not answer our proof of the pre-shared key: the key or \
                         our identity is probably not the one it expects"
                            .into(),
                    );
                }
                return Err(exchange_error("main mode", note, e));
            }
        }
    }
}

async fn quick_mode(
    ex: &Exchanger,
    sa: &mut IsakmpSa,
    flow: Flow,
    lifetime: Duration,
    rng: &SystemRandom,
) -> Result<(Agreement, Repeatable), VpnError> {
    let offer = Offer::new(sa, flow, lifetime, rng)?;
    let mut announced: Option<Duration> = None;
    let mut note = None;
    let result = ex
        .round_trip(offer.request(), |msg| {
            let Ok((header, first, body)) = wire::decode(msg) else {
                return Verdict::Ignore;
            };
            if !sa.owns(&header) || !header.encrypted {
                return Verdict::Ignore;
            }
            if header.exchange == exchange::QUICK && header.message_id == offer.message_id {
                return match offer.on_message(sa, first, body) {
                    Answer::Ignore(why) => {
                        note = Some(why.to_owned());
                        Verdict::Ignore
                    }
                    Answer::Refused(why) => Verdict::Done(Err(why)),
                    Answer::Done(agreement, reply) => Verdict::Done(Ok((
                        *agreement,
                        Repeatable {
                            message_id: offer.message_id,
                            answer: body.to_vec(),
                            reply,
                        },
                    ))),
                };
            }
            if header.exchange != exchange::INFORMATIONAL {
                return Verdict::Ignore;
            }
            let Some(payloads) = sa.open_informational(&header, first, body) else {
                return Verdict::Ignore;
            };
            announced = phase1::isakmp_lifetime(&payloads).or(announced);
            let gone = wire::all(&payloads, payload::DELETE).any(|d| sa.is_deleted_by(d));
            match phase2::refusal(&payloads) {
                Some(why) => Verdict::Done(Err(format!("gateway answered {why}"))),
                None if gone => Verdict::Done(Err("gateway deleted the ISAKMP SA".into())),
                None => Verdict::Ignore,
            }
        })
        .await
        .map_err(|e| exchange_error("quick mode", note, e))?;
    let (agreement, last) =
        result.map_err(|why| VpnError::Rejected(format!("IKEv1 quick mode: {why}")))?;
    ex.send(&last.reply).await?;
    sa.lifetime = announced.map_or(sa.lifetime, |l| l.min(sa.lifetime));
    Ok((agreement, last))
}

#[cfg(test)]
mod tests;
