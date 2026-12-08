//! Experimental IKEv2/IPsec backend for vpn-client-rs: an IKEv2 initiator with
//! EAP-MSCHAPv2 client authentication and ECDSA gateway certificates, and AES-GCM ESP
//! over UDP port 4500, in userspace.
//!
//! This crate holds the IKE message codec ([`wire`]), the fixed proposal and its
//! selection check ([`proposal`]), the key schedule ([`keys`]), SK payload protection
//! ([`sk`]), gateway verification ([`verifier`]), the EAP-MSCHAPv2 peer ([`eap`]) and the
//! handshake ([`handshake`]) over a UDP exchange loop ([`exchange`]). The scope and its
//! limits are recorded in ADR 0007.

// The ESP data path and the engine that consume the established IKE SA are not written
// yet; until they are, only the tests and the live hook reach some items.
#![allow(dead_code)]

mod auth;
mod config;
mod eap;
mod exchange;
mod handshake;
mod keys;
mod proposal;
mod sk;
mod verifier;
mod wire;

#[cfg(test)]
mod testing;

pub use config::{DEFAULT_DPD_INTERVAL, DEFAULT_MTU, EapPassword, IpsecConfig};

/// Time kept back from the connect budget so the handshake reports its own timeout before
/// the session's limit fires.
const CONNECT_MARGIN: std::time::Duration = std::time::Duration::from_secs(1);

/// Entry points for the ignored live tests against the lab gateway. Not a stable API.
#[doc(hidden)]
pub mod live {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use vpn_core::VpnError;

    use crate::exchange::{Exchanger, SaContext, informational};
    use crate::handshake::establish;
    use crate::wire::{Delete, Payload, protocol};
    use crate::{CONNECT_MARGIN, IpsecConfig};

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
        let budget = connect_timeout.saturating_sub(CONNECT_MARGIN);
        let ex = Exchanger::connect(config.gateway, tokio::time::Instant::now() + budget)
            .await
            .map_err(|e| VpnError::Engine(format!("ike socket: {e}")))?;
        let mut sa = establish(config, &ex, rustls_pki_types::UnixTime::now).await?;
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
