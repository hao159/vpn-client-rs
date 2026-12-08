//! Test helpers: hex decoding and the strongSwan known-answer fixture.

use std::collections::BTreeMap;

/// The committed capture from the lab (`scripts/interop/run-m3.sh kat`).
const KAT_FIXTURE: &str = include_str!("../tests/fixtures/kat-strongswan-6.0.1.txt");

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

/// Decodes a hex string, ignoring ASCII whitespace; panics on bad input.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len().is_multiple_of(2), "odd-length hex");
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).expect("hex digit"))
        .collect()
}

/// A parsed known-answer fixture.
pub(crate) struct Kat(BTreeMap<String, Vec<u8>>);

impl Kat {
    /// Parses `key=lowercase-hex` lines; `#` lines are comments. Fails on any key outside
    /// the schema, a repeated key, a missing key or malformed hex.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for (n, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(format!("line {}: no '='", n + 1))?;
            if !KAT_SCHEMA.contains(&key) {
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
        if let Some(missing) = KAT_SCHEMA.iter().find(|k| !map.contains_key(**k)) {
            return Err(format!("missing key '{missing}'"));
        }
        Ok(Self(map))
    }

    /// The committed fixture.
    pub(crate) fn load() -> Self {
        Self::parse(KAT_FIXTURE).expect("committed KAT fixture matches the schema")
    }

    /// A value by key.
    pub(crate) fn get(&self, key: &str) -> &[u8] {
        &self.0[key]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
