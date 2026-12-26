//! Throwaway certificates and keys for profile tests and the profile fuzz harness,
//! generated once per process so that no private key is checked in.

use std::sync::OnceLock;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};

/// The files an OpenVPN or IPsec profile names, as file contents.
pub struct ProfilePki {
    /// A self-signed CA certificate (PEM).
    pub ca_pem: String,
    /// A revocation list of the CA that names no certificate (PEM).
    pub crl_pem: String,
    /// A client certificate issued by the CA (PEM).
    pub client_cert_pem: String,
    /// The client certificate's PKCS#8 private key (PEM).
    pub client_key_pem: String,
    /// An "OpenVPN Static key V1" file with random key material.
    pub static_key: String,
}

/// The process-wide fixture, generated on first use.
pub fn profile_pki() -> &'static ProfilePki {
    static PKI: OnceLock<ProfilePki> = OnceLock::new();
    PKI.get_or_init(generate)
}

fn generate() -> ProfilePki {
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca.distinguished_name
        .push(DnType::CommonName, "profile test ca");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key).expect("ca certificate");
    let issuer = Issuer::new(ca, ca_key);
    let client_key = KeyPair::generate().expect("client key");
    let mut client = CertificateParams::new(Vec::<String>::new()).expect("client params");
    client.distinguished_name.push(DnType::CommonName, "alice");
    let client_cert = client
        .signed_by(&client_key, &issuer)
        .expect("client certificate");
    let crl = vpn_trust::testing::crl(&issuer, &[], 5);
    ProfilePki {
        ca_pem: ca_cert.pem(),
        crl_pem: crl.pem().expect("PEM of a CRL"),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
        static_key: static_key_file(),
    }
}

/// A static key file as `openvpn --genkey secret` writes it, with fresh random bytes.
fn static_key_file() -> String {
    let mut bytes = [0u8; 256];
    getrandom::fill(&mut bytes).expect("random static key");
    let mut text = String::from(
        "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n",
    );
    for line in bytes.chunks(16) {
        for b in line {
            text.push_str(&format!("{b:02x}"));
        }
        text.push('\n');
    }
    text.push_str("-----END OpenVPN Static key V1-----\n");
    text
}
