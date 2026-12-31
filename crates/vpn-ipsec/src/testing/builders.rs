//! Fixed-key and fixed-value builders shared by the unit tests and the fuzz entry points:
//! deterministic SK and ESP keys, an IKE header, one payload of every kind, a gateway's
//! CHILD SA and IKE SA rekey requests, the RFC 2759 EAP-MSCHAPv2 vectors and a valid
//! configuration. Nothing here is random.

use std::net::{IpAddr, SocketAddr};

use secrecy::SecretString;
use zeroize::Zeroizing;

use super::hex;
use crate::cbc_hmac::Integ;
use crate::config::{EapPassword, IpsecConfig};
use crate::eap::EapPeer;
use crate::eap::test_server::EapServer;
use crate::esp::EspSa;
use crate::handshake::ChildSa;
use crate::keys::{ChildKeys, DhGroup, Role};
use crate::proposal::{Cipher, ESN_NONE, IkeSuite, cipher_transforms};
use crate::sk::IkeSaCrypto;
use crate::wire::{
    Configuration, Delete, Header, Identification, Notify, Payload, Proposal, TrafficSelector,
    Transform, cfg, id_type, notify, protocol, transform_type,
};

/// The AES-256-GCM key and salt the initiator seals SK payloads with in [`sk_pair`].
pub(crate) const SK_KEY_I: [u8; 36] = [0x11; 36];
/// The AES-256-GCM key and salt the responder seals SK payloads with in [`sk_pair`].
pub(crate) const SK_KEY_R: [u8; 36] = [0x22; 36];

/// AES-GCM SK protection for the initiator, then the responder's mirror image of it.
pub(crate) fn sk_pair() -> (IkeSaCrypto, IkeSaCrypto) {
    (
        IkeSaCrypto::new(&SK_KEY_I, &SK_KEY_R).unwrap(),
        IkeSaCrypto::new(&SK_KEY_R, &SK_KEY_I).unwrap(),
    )
}

/// AES-CBC/HMAC SK protection for the initiator, then the responder's mirror image of it.
pub(crate) fn sk_cbc_pair(integ: Integ, key_len: usize) -> (IkeSaCrypto, IkeSaCrypto) {
    let cipher = Cipher::Cbc { key_len, integ };
    let (ei, er) = (vec![0x31; key_len], vec![0x32; key_len]);
    let (ai, ar) = (vec![0x41; integ.key_len()], vec![0x42; integ.key_len()]);
    (
        IkeSaCrypto::for_cipher(cipher, (&ei, &ai), (&er, &ar)).unwrap(),
        IkeSaCrypto::for_cipher(cipher, (&er, &ar), (&ei, &ai)).unwrap(),
    )
}

/// The client's inbound ESP SPI in [`esp_pair`].
pub(crate) const ESP_CLIENT_SPI: [u8; 4] = [0xc0, 0, 0, 1];
/// The gateway's inbound ESP SPI in [`esp_pair`].
pub(crate) const ESP_GATEWAY_SPI: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];

/// An AES-256-GCM child SA whose keys are the bytes `seal` and `open` repeated.
pub(crate) fn esp_child(inbound: [u8; 4], outbound: [u8; 4], seal: u8, open: u8) -> ChildSa {
    ChildSa {
        inbound_spi: inbound,
        outbound_spi: outbound,
        cipher: Cipher::Gcm { key_len: 32 },
        keys: ChildKeys {
            encr_i: Zeroizing::new(vec![seal; 36]),
            integ_i: Zeroizing::new(Vec::new()),
            encr_r: Zeroizing::new(vec![open; 36]),
            integ_r: Zeroizing::new(Vec::new()),
        },
        role: Role::Initiator,
    }
}

/// The client's SA and the gateway's mirror image of it.
pub(crate) fn esp_pair() -> (EspSa, EspSa) {
    (
        EspSa::new(&esp_child(ESP_CLIENT_SPI, ESP_GATEWAY_SPI, 1, 2)).unwrap(),
        EspSa::new(&esp_child(ESP_GATEWAY_SPI, ESP_CLIENT_SPI, 2, 1)).unwrap(),
    )
}

/// A zeroed IPv4 packet of `len` bytes with version 4 and a 20-byte header.
pub(crate) fn ipv4(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p
}

/// A `len`-byte IPv6 packet of zeros, from 40 bytes on.
pub(crate) fn ipv6(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p
}

/// An AES-128-CBC/HMAC child SA whose keys derive from the bytes `seal` and `open`.
pub(crate) fn esp_cbc_child(
    inbound: [u8; 4],
    outbound: [u8; 4],
    seal: u8,
    open: u8,
    integ: Integ,
) -> ChildSa {
    ChildSa {
        inbound_spi: inbound,
        outbound_spi: outbound,
        cipher: Cipher::Cbc { key_len: 16, integ },
        keys: ChildKeys {
            encr_i: Zeroizing::new(vec![seal; 16]),
            integ_i: Zeroizing::new(vec![seal ^ 0x80; integ.key_len()]),
            encr_r: Zeroizing::new(vec![open; 16]),
            integ_r: Zeroizing::new(vec![open ^ 0x80; integ.key_len()]),
        },
        role: Role::Initiator,
    }
}

/// An IKE header with SPIs 1… and 2… .
pub(crate) fn wire_header(exchange: u8, flags: u8, message_id: u32) -> Header {
    Header {
        spi_i: [1; 8],
        spi_r: [2; 8],
        exchange,
        flags,
        message_id,
    }
}

/// An address literal.
pub(crate) fn v4(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// One payload of every kind the codec knows, in an order the codec accepts.
pub(crate) fn every_payload() -> Vec<Payload> {
    vec![
        Payload::Sa(vec![
            Proposal {
                number: 1,
                protocol: protocol::IKE,
                spi: vec![],
                transforms: vec![
                    Transform {
                        kind: transform_type::ENCR,
                        id: 20,
                        key_len: Some(256),
                    },
                    Transform {
                        kind: transform_type::PRF,
                        id: 5,
                        key_len: None,
                    },
                    Transform {
                        kind: transform_type::KE,
                        id: 19,
                        key_len: None,
                    },
                ],
            },
            Proposal {
                number: 2,
                protocol: protocol::ESP,
                spi: vec![9, 8, 7, 6],
                transforms: vec![Transform {
                    kind: transform_type::ESN,
                    id: 0,
                    key_len: None,
                }],
            },
        ]),
        Payload::Ke {
            group: 19,
            data: vec![7; 64],
        },
        Payload::IdI(Identification::new(
            id_type::RFC822_ADDR,
            b"user@example.test".to_vec(),
        )),
        Payload::IdR(Identification {
            id_type: id_type::FQDN,
            reserved: [1, 2, 3],
            data: b"gw.test".to_vec(),
        }),
        Payload::Cert {
            encoding: 4,
            data: vec![0x30, 0x01, 0x00],
        },
        Payload::CertReq {
            encoding: 4,
            data: vec![0xaa; 20],
        },
        Payload::Auth {
            method: 14,
            data: vec![5; 40],
        },
        Payload::Nonce(vec![3; 32]),
        Payload::Notify(Notify {
            protocol: 3,
            spi: vec![1, 2, 3, 4],
            kind: notify::REKEY_SA,
            data: vec![],
        }),
        Payload::Notify(Notify::new(notify::INVALID_KE_PAYLOAD, vec![0, 20])),
        Payload::Delete(Delete {
            protocol: 3,
            spis: vec![vec![1, 1, 1, 1], vec![2, 2, 2, 2]],
        }),
        Payload::Delete(Delete {
            protocol: 1,
            spis: vec![],
        }),
        Payload::Vendor(b"vendor".to_vec()),
        Payload::TsI(vec![TrafficSelector {
            ip_protocol: 0,
            start_port: 0,
            end_port: 65535,
            start: v4("10.209.0.2"),
            end: v4("10.209.0.2"),
        }]),
        Payload::TsR(vec![TrafficSelector {
            ip_protocol: 6,
            start_port: 7,
            end_port: 7,
            start: "fd00::1".parse().unwrap(),
            end: "fd00::ff".parse().unwrap(),
        }]),
        Payload::Cp(Configuration {
            cfg_type: cfg::REQUEST,
            attributes: vec![
                (cfg::INTERNAL_IP4_ADDRESS, vec![]),
                (cfg::INTERNAL_IP4_DNS, vec![10, 0, 0, 1]),
            ],
        }),
        Payload::Eap(vec![2, 7, 0, 6, 1, b'x']),
    ]
}

// RFC 2759 §9.2 "Hash Example" (https://www.rfc-editor.org/rfc/rfc2759.txt), which
// RFC 3079 §3.5.3 repeats as the initial values of its 128-bit sample.
/// The RFC 2759 §9.2 user name.
pub(crate) const RFC_USER: &str = "User";
/// The RFC 2759 §9.2 password.
pub(crate) const RFC_PASSWORD: &str = "clientPass";
/// The RFC 2759 §9.2 authenticator challenge.
pub(crate) const RFC_AUTH_CHALLENGE: &str = "5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28";
/// The RFC 2759 §9.2 peer challenge.
pub(crate) const RFC_PEER_CHALLENGE: &str = "21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E";

/// A hex vector as an array; panics on a length mismatch.
pub(crate) fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().expect("vector length")
}

/// A password as a secret.
pub(crate) fn password(s: &str) -> SecretString {
    SecretString::from(s.to_string())
}

/// A peer with the RFC 2759 password and peer challenge.
pub(crate) fn rfc_peer(identity: &str) -> EapPeer {
    EapPeer::new(identity.to_string(), password(RFC_PASSWORD))
        .with_peer_challenge(arr(RFC_PEER_CHALLENGE))
}

/// A server with the RFC 2759 authenticator challenge.
pub(crate) fn rfc_server(identity: &str, password: &str) -> EapServer {
    EapServer::new(identity, password, false).with_challenge(arr(RFC_AUTH_CHALLENGE))
}

/// A valid configuration for `ca_pem`; tests change single fields.
pub(crate) fn config(gateway: SocketAddr, ca_pem: String) -> IpsecConfig {
    IpsecConfig {
        gateway: gateway.to_string(),
        ca_pem,
        gateway_id: "gw.example.test".into(),
        eap_identity: "user@example.test".into(),
        eap_password: Some(EapPassword::new("not-a-real-password".into())),
        ..IpsecConfig::default()
    }
}

/// A traffic selector for every IPv4 address, port and protocol.
pub(crate) fn any_ipv4() -> TrafficSelector {
    TrafficSelector {
        ip_protocol: 0,
        start_port: 0,
        end_port: 65535,
        start: v4("0.0.0.0"),
        end: v4("255.255.255.255"),
    }
}

/// A traffic selector for every IPv6 address, port and protocol.
pub(crate) fn any_ipv6() -> TrafficSelector {
    TrafficSelector {
        start: "::".parse().expect("a literal address"),
        end: std::net::Ipv6Addr::from(u128::MAX).into(),
        ..any_ipv4()
    }
}

fn plain(kind: u8, id: u16) -> Transform {
    Transform {
        kind,
        id,
        key_len: None,
    }
}

/// A gateway's request to rekey the CHILD SA it receives on `rekey_spi`, as strongSwan
/// sends it: `N(REKEY_SA), SA, Ni, [KEi], TSi, TSr`. The single proposal offers `cipher`,
/// the group of `ke` when there is one, and no ESN, with `new_spi` as the gateway's
/// inbound SPI of the new SA.
pub(crate) fn child_rekey_request(
    rekey_spi: [u8; 4],
    new_spi: [u8; 4],
    ni: &[u8],
    ke: Option<(DhGroup, &[u8])>,
    cipher: Cipher,
) -> Vec<Payload> {
    let mut transforms = cipher_transforms(cipher);
    if let Some((group, _)) = ke {
        transforms.push(plain(transform_type::KE, group.id()));
    }
    transforms.push(plain(transform_type::ESN, ESN_NONE));
    let mut payloads = vec![
        Payload::Notify(Notify {
            protocol: protocol::ESP,
            spi: rekey_spi.to_vec(),
            kind: notify::REKEY_SA,
            data: vec![],
        }),
        Payload::Sa(vec![Proposal {
            number: 1,
            protocol: protocol::ESP,
            spi: new_spi.to_vec(),
            transforms,
        }]),
        Payload::Nonce(ni.to_vec()),
    ];
    if let Some((group, public)) = ke {
        payloads.push(Payload::Ke {
            group: group.id(),
            data: public.to_vec(),
        });
    }
    payloads.push(Payload::TsI(vec![any_ipv4()]));
    payloads.push(Payload::TsR(vec![any_ipv4()]));
    payloads
}

/// A gateway's request to rekey the IKE SA it arrives on: `SA, Ni, KEi`, one proposal
/// with `suite` and `new_spi` as the gateway's SPI of the new SA.
pub(crate) fn ike_rekey_request(
    new_spi: [u8; 8],
    ni: &[u8],
    ke: (DhGroup, &[u8]),
    suite: IkeSuite,
) -> Vec<Payload> {
    let mut transforms = cipher_transforms(suite.cipher);
    transforms.push(plain(transform_type::PRF, suite.prf.transform_id()));
    transforms.push(plain(transform_type::KE, ke.0.id()));
    vec![
        Payload::Sa(vec![Proposal {
            number: 1,
            protocol: protocol::IKE,
            spi: new_spi.to_vec(),
            transforms,
        }]),
        Payload::Nonce(ni.to_vec()),
        Payload::Ke {
            group: ke.0.id(),
            data: ke.1.to_vec(),
        },
    ]
}
