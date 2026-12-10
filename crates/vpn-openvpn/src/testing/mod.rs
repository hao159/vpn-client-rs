//! Test and fuzz surface: the in-test OpenVPN server for unit tests and the fuzz entry
//! points with the fixed key material they share.

#[cfg(test)]
mod fixtures;
#[cfg(test)]
pub(crate) use fixtures::*;

pub mod fuzz;

use zeroize::Zeroizing;

use crate::control::{KEY_MATERIAL_LEN, KeyMaterial};

/// Deterministic TLS-EKM block (byte `i` is `i`), so data-channel tests, fuzzing and
/// benchmarks seal and open with the same keys on every run.
pub(crate) fn fixed_key_material() -> KeyMaterial {
    let mut k = Zeroizing::new([0u8; KEY_MATERIAL_LEN]);
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    k
}
