//! Experimental IKEv2/IPsec backend for vpn-client-rs: an IKEv2 initiator with
//! EAP-MSCHAPv2 client authentication and ECDSA gateway certificates, and AES-GCM ESP
//! over UDP port 4500, in userspace.
//!
//! This crate holds the IKE message codec ([`wire`]), the fixed proposal and its
//! selection check ([`proposal`]), the key schedule ([`keys`]) and SK payload
//! protection ([`sk`]). The scope and its limits are recorded in ADR 0007.

// The handshake and the driver that use these modules are not written yet; until they
// are, only the tests reach most items.
#![allow(dead_code)]

mod keys;
mod proposal;
mod sk;
mod wire;

#[cfg(test)]
mod testing;
