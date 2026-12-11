//! Test and fuzz support, not a stable API: fixed-key builders shared by the unit tests and
//! the fuzz entry points in [`fuzz`], and (for unit tests only) the known-answer and
//! gateway-capture fixtures.

mod builders;
#[cfg(test)]
mod fixtures;
pub mod fuzz;
#[cfg(test)]
pub(crate) mod in_flight;

pub(crate) use builders::*;
#[cfg(test)]
pub(crate) use fixtures::*;

/// Decodes a hex string, ignoring ASCII whitespace; panics on bad input.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len().is_multiple_of(2), "odd-length hex");
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).expect("hex digit"))
        .collect()
}
