//! Experimental IKEv2/IPsec backend for vpn-client-rs: an IKEv2 initiator with
//! EAP-MSCHAPv2 client authentication and ECDSA gateway certificates, and AES-GCM ESP
//! over UDP port 4500, in userspace.
//!
//! This crate holds the IKE message codec (`wire`), the fixed proposal and its
//! selection check (`proposal`), the key schedule (`keys`), SK payload protection
//! (`sk`), gateway verification (`verifier`), the EAP-MSCHAPv2 peer (`eap`) and the
//! handshake (`handshake`) over a UDP exchange loop (`exchange`). The scope and its
//! limits are recorded in ADR 0007.
//!
//! FortiGate gateways (ADR 0008) add RFC 4754 ECDSA AUTH, configuration subnets, an
//! appended one-time code ([`IpsecConfig::otp`]) and a bounded wait for a push approval
//! ([`IpsecConfig::push_wait`]). AES-CBC with HMAC-SHA2 is always offered after AES-GCM.
//! Legacy mechanisms, such as an RSA SHA-1 gateway AUTH, need an opt-in in
//! [`IpsecConfig::security`] (ADR 0013).
//!
//! Source compatibility: [`IpsecConfig`] gained fields and a `Default`. Struct literals
//! must end with `..IpsecConfig::default()`.

// The ESP data path and the engine that consume the established IKE SA are not written
// yet; until they are, only the tests and the live hook reach some items.
#![allow(dead_code)]

mod auth;
mod cbc_hmac;
mod config;
mod driver;
mod eap;
mod engine;
mod esp;
mod exchange;
mod handshake;
#[cfg(feature = "l2tp")]
mod ikev1;
mod keys;
#[cfg(feature = "l2tp")]
mod l2tp_engine;
mod l2tp_policy;
#[cfg(feature = "l2tp")]
mod l2tp_session;
mod legacy_sig;
mod proposal;
mod rekey;
mod sk;
mod verifier;
mod wire;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

pub use config::{DEFAULT_DPD_INTERVAL, DEFAULT_MTU, EapPassword, IkePresharedKey, IpsecConfig};
pub use engine::IpsecEngine;
#[cfg(feature = "l2tp")]
pub use l2tp_engine::{IkeVersion, L2tpConfig, L2tpEngine};
#[cfg(feature = "l2tp")]
pub use vpn_l2tp::{
    ChapCredentials, EapTls as L2tpEapTls, Gateway as L2tpGateway, PppAuth as L2tpPppAuth,
};
pub use vpn_ppp_eap::{EapTls, Gateway as EapTlsServer};

/// Entry points for the ignored live tests against the lab gateway. Not a stable API.
#[doc(hidden)]
pub mod live {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use vpn_core::VpnError;

    use crate::IpsecConfig;
    use crate::engine::CONNECT_MARGIN;
    use crate::exchange::{Exchanger, SaContext, informational};
    use crate::handshake::establish;
    use crate::wire::{Delete, Payload, protocol};

    /// What a live handshake produced.
    #[derive(Debug)]
    pub struct HandshakeReport {
        /// The assigned virtual address.
        pub address: Ipv4Addr,
        /// DNS servers from the gateway.
        pub dns: Vec<IpAddr>,
        /// Time from the first request to the established IKE SA.
        pub elapsed: Duration,
        /// Handshake attempts, counting restarts.
        pub attempts: usize,
        /// COOKIEs echoed.
        pub cookies: u8,
        /// KE group requested by INVALID_KE_PAYLOAD, if any.
        pub ke_retry_group: Option<u16>,
    }

    /// Establishes an IKE SA within `connect_timeout`, then deletes it with an
    /// INFORMATIONAL exchange that the gateway must acknowledge.
    pub async fn handshake_then_delete(
        config: &IpsecConfig,
        connect_timeout: Duration,
    ) -> Result<HandshakeReport, VpnError> {
        config.validate()?;
        let started = Instant::now();
        let deadline = vpn_core::ConnectDeadline::new(connect_timeout, Duration::ZERO)
            .with_margin(CONNECT_MARGIN);
        let gateway = crate::engine::resolve(&config.gateway, deadline.instant()).await?;
        let ex = Exchanger::connect(gateway, deadline)
            .await
            .map_err(|e| VpnError::Engine(format!("ike socket: {e}")))?;
        let mut sa = establish(config, &ex, gateway, rustls_pki_types::UnixTime::now).await?;
        let elapsed = started.elapsed();
        let report = HandshakeReport {
            address: sa.tunnel.address,
            dns: sa.tunnel.dns.clone(),
            elapsed,
            attempts: sa.stats.attempts,
            cookies: sa.stats.cookies,
            ke_retry_group: sa.stats.ke_retry_group,
        };
        let ctx = SaContext {
            spi_i: sa.spi_i,
            spi_r: sa.spi_r,
            crypto: &mut sa.crypto,
            next_request_id: &mut sa.next_request_id,
        };
        informational(
            &ex,
            ctx,
            &[Payload::Delete(Delete {
                protocol: protocol::IKE,
                spis: vec![],
            })],
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .map_err(|e| VpnError::Handshake(format!("DELETE not acknowledged: {e}")))?;
        Ok(report)
    }
}

#[cfg(feature = "l2tp-lab")]
pub use handshake::{L2tpLabControl, L2tpLabEngine};

#[cfg(feature = "l2tp-lab")]
pub use vpn_l2tp::{EapTls as L2tpLabAuth, Gateway as L2tpLabGateway};
