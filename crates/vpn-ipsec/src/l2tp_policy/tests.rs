//! Socket-free messages only. Synthetic IKE keys and transcript, ephemeral test
//! CA, RFC EAP test vector. The peer shares the client's codec and crypto.
use super::*;
use crate::eap::EapStep;
use crate::proposal::Cipher;
use crate::testing::{
    ESP_CLIENT_SPI, ESP_GATEWAY_SPI, RFC_PASSWORD, RFC_USER, rfc_peer, rfc_server, sk_pair,
    wire_header,
};
use crate::verifier::tests::{GATEWAY, TestCa};
use crate::verifier::{GatewayId, verify_gateway};
use crate::wire::{self, Proposal, Transform, protocol, transform_type};
use rustls_pki_types::UnixTime;

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 4);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 5);
const SOURCE: NonZeroU16 = NonZeroU16::new(45020).unwrap();
const PRF: Prf = Prf::HmacSha256;

fn offer() -> Offer {
    Offer::new(LOCAL, PEER, SOURCE, ESP_CLIENT_SPI).unwrap()
}

#[test]
fn requires_fixed_hosts_and_an_assignable_inbound_spi() {
    for (local, peer) in [
        (LOCAL, LOCAL),
        (Ipv4Addr::UNSPECIFIED, PEER),
        (LOCAL, Ipv4Addr::BROADCAST),
    ] {
        assert!(matches!(
            Offer::new(local, peer, SOURCE, ESP_CLIENT_SPI),
            Err(Refusal::Endpoint)
        ));
    }
    assert!(matches!(
        Offer::new(LOCAL, PEER, SOURCE, [0, 0, 0, 42]),
        Err(Refusal::Spi)
    ));
}

fn udp(ip: Ipv4Addr, port: u16) -> TrafficSelector {
    TrafficSelector {
        start: ip.into(),
        end: ip.into(),
        start_port: port,
        end_port: port,
        ip_protocol: 17,
    }
}

#[test]
fn encrypted_child_offer_is_transport_only_and_has_no_virtual_address_request() {
    let (mut client, server) = sk_pair();
    let request = wire_header(exchange::IKE_AUTH, flags::INITIATOR, 1);
    let message = client.seal(&request, &offer().payloads()).unwrap();
    let (header, decoded) = server.open(&message).unwrap();
    assert_eq!(header, request);
    let [mode, Payload::Sa(sa), tsi, tsr] = decoded.as_slice() else {
        panic!("expected four child-policy payloads");
    };
    assert_eq!(*mode, Payload::Notify(Notify::new(16391, vec![])));
    assert_eq!(sa.len(), 1);
    assert_eq!(sa[0].spi, ESP_CLIENT_SPI);
    assert_eq!(sa[0].protocol, protocol::ESP);
    assert_eq!(*tsi, Payload::TsI(vec![udp(LOCAL, 45020)]));
    assert_eq!(*tsr, Payload::TsR(vec![udp(PEER, 1701)]));
}

// Independently choose AES-256-GCM, NO_ESN, a distinct SPI and the two hosts.
fn selection() -> Payload {
    Payload::Sa(vec![Proposal {
        number: 1,
        protocol: protocol::ESP,
        spi: ESP_GATEWAY_SPI.to_vec(),
        transforms: vec![
            Transform {
                kind: transform_type::ENCR,
                id: 20,
                key_len: Some(256),
            },
            Transform {
                kind: transform_type::ESN,
                id: 0,
                key_len: None,
            },
        ],
    }])
}

fn answer(mode: bool, port: u16, include_auth: bool) -> Result<Agreement, Refusal> {
    let ca = TestCa::new("temporary L2TP policy fixture");
    let cert = ca.gateway();
    let gateway = GatewayId::parse(GATEWAY).unwrap();
    let idr = gateway.idr();
    let init = wire::encode_message(
        &wire_header(exchange::IKE_SA_INIT, flags::RESPONSE, 0),
        &[Payload::Nonce(vec![2; 32])],
    );
    let octets = auth::signed_octets(PRF, &init, &[1; 32], &[3; 32], &idr);
    let signature = cert.auth_p256(&octets);
    verify_gateway(&ca.trust(), &[cert.der], &gateway, &idr, UnixTime::now())
        .unwrap()
        .verify_auth(auth::METHOD_DIGITAL_SIGNATURE, &signature, &octets, false)
        .unwrap();

    // Only the fixture runs the EAP method in memory, not a real login.
    let mut peer = rfc_peer(RFC_USER);
    let mut server = rfc_server(RFC_USER, RFC_PASSWORD);
    let mut eap = server.start();
    let msk = loop {
        match peer.handle(&eap).unwrap() {
            EapStep::Respond(reply) => eap = server.handle(&reply),
            EapStep::Success(msk) => break msk,
        }
    };
    let mut payloads = vec![];
    if include_auth {
        payloads.push(Payload::Auth {
            method: auth::METHOD_SHARED_KEY,
            data: auth::msk_auth(PRF, &server.msk().unwrap(), &octets).to_vec(),
        });
    }
    if mode {
        payloads.push(Payload::Notify(Notify::new(16391, vec![])));
    }
    payloads.extend([
        selection(),
        Payload::TsI(vec![udp(LOCAL, 45020)]),
        Payload::TsR(vec![udp(PEER, port)]),
    ]);
    let (client, mut gateway) = sk_pair();
    let final_request = wire_header(exchange::IKE_AUTH, flags::INITIATOR, 5);
    let final_response = wire_header(exchange::IKE_AUTH, flags::RESPONSE, 5);
    let message = gateway.seal(&final_response, &payloads).unwrap();
    let authenticated = FinalAnswer::open(&client, &final_request, PRF, &msk, &octets, &message)?;
    offer().confirm(authenticated)
}

#[test]
fn authenticated_confirmation_preserves_both_endpoints_and_directional_spis() {
    let agreement = answer(true, 1701, true).unwrap();
    assert_eq!(agreement.local, SocketAddrV4::new(LOCAL, 45020));
    assert_eq!(agreement.peer, SocketAddrV4::new(PEER, 1701));
    assert_eq!(agreement.inbound_spi, ESP_CLIENT_SPI);
    assert_eq!(agreement.esp.peer_spi, ESP_GATEWAY_SPI);
    assert_eq!(agreement.esp.cipher, Cipher::Gcm { key_len: 32 });
}

#[test]
fn a_declined_mode_or_changed_peer_port_is_not_transport_agreement() {
    assert_eq!(answer(false, 1701, true), Err(Refusal::Mode));
    assert_eq!(answer(true, 1702, true), Err(Refusal::Selectors));
}

#[test]
fn encrypted_status_does_not_replace_final_eap_authentication() {
    assert_eq!(answer(true, 1701, false), Err(Refusal::Authentication));
}
