//! The strongSwan known-answer fixture and the FortiGate gateway-authentication captures.

use std::collections::BTreeMap;

use super::hex;

/// The committed capture from the lab (`scripts/interop/run-m3.sh kat`).
const KAT_FIXTURE: &str = include_str!("../../tests/fixtures/kat-strongswan-6.0.1.txt");
/// The committed rekey capture from the lab (`scripts/interop/run-m3.sh kat-rekey`).
const KAT_REKEY_FIXTURE: &str = include_str!("../../tests/fixtures/kat-rekey-strongswan-6.0.1.txt");

/// The only keys the fixture may hold; the same schema `m3-kat-check.py` enforces.
const KAT_SCHEMA: [&str; 14] = [
    "ke_secret",
    "ni",
    "nr",
    "spi_i",
    "spi_r",
    "skeyseed",
    "sk_d",
    "sk_ei",
    "sk_er",
    "sk_pi",
    "sk_pr",
    "child_enc_i",
    "child_enc_r",
    "msk",
];

/// The keys of the rekey fixture; the same schema `m3-kat-check.py` enforces. `sk_d`
/// seeds the CHILD SA rekey without a key exchange (`child_*`) and, as the old `SK_d`, the
/// IKE SA rekey (`ike_*`); `pfs_*` is a CHILD SA rekey with an ECP-256 key exchange on a
/// second IKE SA.
const KAT_REKEY_SCHEMA: [&str; 22] = [
    "sk_d",
    "child_ni",
    "child_nr",
    "child_enc_i",
    "child_enc_r",
    "pfs_sk_d",
    "pfs_ke_secret",
    "pfs_ni",
    "pfs_nr",
    "pfs_enc_i",
    "pfs_enc_r",
    "ike_ke_secret",
    "ike_ni",
    "ike_nr",
    "ike_spi_i",
    "ike_spi_r",
    "ike_skeyseed",
    "ike_sk_d",
    "ike_sk_ei",
    "ike_sk_er",
    "ike_sk_pi",
    "ike_sk_pr",
];

/// A parsed known-answer fixture.
pub(crate) struct Kat(BTreeMap<String, Vec<u8>>);

impl Kat {
    /// Parses `key=lowercase-hex` lines of the first-handshake schema.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        Self::parse_with(text, &KAT_SCHEMA)
    }

    /// Parses `key=lowercase-hex` lines; `#` lines are comments. Fails on any key outside
    /// `schema`, a repeated key, a missing key or malformed hex.
    fn parse_with(text: &str, schema: &[&str]) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for (n, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(format!("line {}: no '='", n + 1))?;
            if !schema.contains(&key) {
                return Err(format!("line {}: key '{key}' is not in the schema", n + 1));
            }
            let valid = !value.is_empty()
                && value.len() % 2 == 0
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !valid {
                return Err(format!("line {}: value is not lowercase hex", n + 1));
            }
            if map.insert(key.to_string(), hex(value)).is_some() {
                return Err(format!("line {}: duplicate key '{key}'", n + 1));
            }
        }
        if let Some(missing) = schema.iter().find(|k| !map.contains_key(**k)) {
            return Err(format!("missing key '{missing}'"));
        }
        Ok(Self(map))
    }

    /// The committed fixture.
    pub(crate) fn load() -> Self {
        Self::parse(KAT_FIXTURE).expect("committed KAT fixture matches the schema")
    }

    /// The committed rekey fixture.
    pub(crate) fn load_rekey() -> Self {
        Self::parse_with(KAT_REKEY_FIXTURE, &KAT_REKEY_SCHEMA)
            .expect("committed rekey KAT fixture matches the schema")
    }

    /// A value by key.
    pub(crate) fn get(&self, key: &str) -> &[u8] {
        &self.0[key]
    }
}

/// One FortiGate gateway-authentication capture (`scripts/interop/m4-capture.sh`): the
/// IKE_AUTH response that carries the gateway's AUTH, as a strongSwan oracle verified it.
pub(crate) struct GatewayCapture {
    pub(crate) captured_at: u64,
    pub(crate) gateway_id: String,
    pub(crate) auth_response_bytes: usize,
    pub(crate) idr_type: u8,
    pub(crate) idr: Vec<u8>,
    pub(crate) certs: Vec<Vec<u8>>,
    pub(crate) auth_method: u8,
    pub(crate) auth_data: Vec<u8>,
    pub(crate) octets: Vec<u8>,
}

/// The capture fields, in the order the extractor writes them; only `cert` repeats.
const CAPTURE_SCHEMA: [&str; 13] = [
    "fortios",
    "captured_at",
    "gateway_id",
    "ike_proposal",
    "init_payloads",
    "auth_payloads",
    "auth_response_bytes",
    "idr_type",
    "idr",
    "cert",
    "auth_method",
    "auth_data",
    "octets",
];

impl GatewayCapture {
    /// Parses `key=value` lines (`#` lines are comments), with the same fixed schema as
    /// `m4-capture-extract.py check`: no unknown key, every key once except `cert`.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut fields: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (n, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(format!("line {}: no '='", n + 1))?;
            if !CAPTURE_SCHEMA.contains(&key) {
                return Err(format!("line {}: key '{key}' is not in the schema", n + 1));
            }
            fields.entry(key).or_default().push(value);
        }
        for key in CAPTURE_SCHEMA {
            match fields.get(key).map_or(0, Vec::len) {
                0 => return Err(format!("missing key '{key}'")),
                1 => {}
                _ if key == "cert" => {}
                _ => return Err(format!("duplicate key '{key}'")),
            }
        }
        let one = |k: &str| fields[k][0];
        let number = |k: &str| -> Result<u64, String> {
            one(k).parse().map_err(|_| format!("'{k}' is not a number"))
        };
        let bytes = |v: &str| -> Result<Vec<u8>, String> {
            let lower = v
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if v.is_empty() || !v.len().is_multiple_of(2) || !lower {
                return Err("value is not lowercase hex".to_string());
            }
            Ok(hex(v))
        };
        let small = |k: &str| -> Result<u8, String> {
            u8::try_from(number(k)?).map_err(|_| format!("'{k}' is out of range"))
        };
        Ok(Self {
            captured_at: number("captured_at")?,
            gateway_id: one("gateway_id").to_string(),
            auth_response_bytes: usize::try_from(number("auth_response_bytes")?)
                .map_err(|_| "size out of range".to_string())?,
            idr_type: small("idr_type")?,
            idr: bytes(one("idr"))?,
            certs: fields["cert"]
                .iter()
                .map(|c| bytes(c))
                .collect::<Result<_, _>>()?,
            auth_method: small("auth_method")?,
            auth_data: bytes(one("auth_data"))?,
            octets: bytes(one("octets"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_parser_rejects_anything_outside_the_schema() {
        let good = "fortios=7.4.14\ncaptured_at=1\ngateway_id=g\nike_proposal=p\n\
            init_payloads=SA\nauth_payloads=IDr\nauth_response_bytes=9\nidr_type=2\nidr=67\n\
            cert=00\ncert=01\nauth_method=9\nauth_data=00\noctets=00\n";
        let c = GatewayCapture::parse(good).unwrap();
        assert_eq!(c.certs, vec![vec![0], vec![1]]);
        for bad in [
            format!("{good}secret=00\n"),
            format!("{good}octets=00\n"),
            good.replace("octets=00\n", ""),
            good.replace("idr=67", "idr=6G"),
            good.replace("idr=67", "idr=ABCD"),
            good.replace("auth_method=9", "auth_method=300"),
        ] {
            assert!(GatewayCapture::parse(&bad).is_err(), "accepted:\n{bad}");
        }
    }

    #[test]
    fn fixture_holds_only_schema_keys() {
        let kat = Kat::load();
        assert_eq!(kat.0.len(), KAT_SCHEMA.len());
        assert_eq!(kat.get("ni").len(), 32);
        assert_eq!(kat.get("spi_i").len(), 8);
        assert!(KAT_FIXTURE.contains(
            "# suite: IKE:AES_GCM_16_256/PRF_HMAC_SHA2_256/ECP_256 ESP:AES_GCM_16_256/NO_EXT_SEQ"
        ));
    }

    #[test]
    fn rekey_fixture_holds_only_schema_keys() {
        let kat = Kat::load_rekey();
        assert_eq!(kat.0.len(), KAT_REKEY_SCHEMA.len());
        assert_eq!(kat.get("ike_spi_i").len(), 8);
        assert!(KAT_REKEY_FIXTURE.contains("torn down"));
        assert!(Kat::parse(KAT_REKEY_FIXTURE).is_err(), "schemas do not mix");
    }

    #[test]
    fn parser_rejects_anything_outside_the_schema() {
        let good: String = KAT_SCHEMA.iter().map(|k| format!("{k}=00ff\n")).collect();
        assert!(Kat::parse(&good).is_ok());
        for bad in [
            format!("{good}password=0011\n"),
            format!("{good}ni=0011\n"),
            good.replace("msk=00ff\n", ""),
            good.replace("ni=00ff", "ni=00FF"),
            good.replace("ni=00ff", "ni=0f0"),
            good.replace("ni=00ff", "ni=secret"),
            good.replace("ni=00ff", "ni 00ff"),
        ] {
            assert!(Kat::parse(&bad).is_err(), "accepted:\n{bad}");
        }
    }
}
