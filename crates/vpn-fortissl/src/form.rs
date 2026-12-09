//! Form bodies and the gateway's small text formats.
//!
//! [`Form`] writes `application/x-www-form-urlencoded` bodies with every name and value
//! percent-encoded, including values echoed from a challenge, so a password or realm
//! containing `& = + % ;` cannot add or split fields. The parsers read the token
//! challenge (`name=value,...`) and the inputs of the HTML 2FA form; both are bounded
//! and never panic on arbitrary bytes.

use zeroize::Zeroizing;

/// Most fields read from a challenge or an HTML form.
const MAX_FIELDS: usize = 64;
/// Longest field value kept.
const MAX_VALUE: usize = 4096;

/// Appends `s` percent-encoded: everything but RFC 3986 unreserved characters.
pub(crate) fn encode_component(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0xf)]));
        }
    }
}

/// An urlencoded form body; zeroized on drop because it may hold a password or code.
#[derive(Default)]
pub(crate) struct Form(Zeroizing<String>);

impl Form {
    /// Appends `name=value`, both percent-encoded.
    pub(crate) fn push(&mut self, name: &str, value: &str) -> &mut Self {
        if !self.0.is_empty() {
            self.0.push('&');
        }
        encode_component(name, &mut self.0);
        self.0.push('=');
        encode_component(value, &mut self.0);
        self
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::fmt::Debug for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Form(<redacted>)")
    }
}

/// Parses a token challenge body: comma-separated `name=value` pairs. Names are
/// trimmed; pieces without `=` are skipped.
pub(crate) fn parse_pairs(body: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(body);
    text.split(',')
        .filter_map(|piece| {
            let (name, value) = piece.split_once('=')?;
            let name = name.trim();
            (!name.is_empty()).then(|| {
                (
                    name.to_owned(),
                    truncate(value.trim_end_matches(['\r', '\n'])),
                )
            })
        })
        .take(MAX_FIELDS)
        .collect()
}

/// One `<input>` of an HTML form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Input {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) value: String,
}

/// The `<input>` elements of an HTML page, in order. A tolerant scanner, not an HTML
/// parser: it reads the `name`, `type` and `value` attributes of each `<input` tag.
pub(crate) fn parse_inputs(html: &[u8]) -> Vec<Input> {
    let text = String::from_utf8_lossy(html);
    let lower = text.to_ascii_lowercase();
    let mut inputs = Vec::new();
    let mut at = 0;
    while inputs.len() < MAX_FIELDS {
        let Some(start) = lower[at..].find("<input") else {
            break;
        };
        let tag_start = at + start + "<input".len();
        let attrs = attributes(&text[tag_start..]);
        at = tag_start + attrs.consumed;
        let mut input = Input::default();
        for (name, value) in attrs.pairs {
            match name.as_str() {
                "name" => input.name = value,
                "type" => input.kind = value.to_ascii_lowercase(),
                "value" => input.value = value,
                _ => {}
            }
        }
        if !input.name.is_empty() {
            inputs.push(input);
        }
    }
    inputs
}

struct Attributes {
    pairs: Vec<(String, String)>,
    consumed: usize,
}

/// Reads attributes up to the closing `>` (or the end of the text).
fn attributes(s: &str) -> Attributes {
    let b = s.as_bytes();
    let mut i = 0;
    let mut pairs = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'>' {
            return Attributes {
                pairs,
                consumed: (i + 1).min(b.len()),
            };
        }
        let name_start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let name = s[name_start..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let quote = b[i];
                let start = i + 1;
                let end = b[start..]
                    .iter()
                    .position(|&c| c == quote)
                    .map_or(b.len(), |p| start + p);
                value = decode_entities(&s[start..end]);
                i = (end + 1).min(b.len());
            } else {
                let start = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                value = decode_entities(&s[start..i]);
            }
        }
        if pairs.len() < MAX_FIELDS && !name.is_empty() {
            pairs.push((name, truncate(&value)));
        }
        if name_start == i {
            // A stray `=` or similar: skip one byte so the scan always advances.
            i += 1;
        }
    }
}

/// Decodes the five predefined XML entities; anything else is kept as is.
fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn truncate(s: &str) -> String {
    if s.len() <= MAX_VALUE {
        return s.to_owned();
    }
    let mut end = MAX_VALUE;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests;
