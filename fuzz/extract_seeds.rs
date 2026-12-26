//! Writes each crate's `testing::fuzz::seeds()` (built from the fixtures and unit-test
//! vectors in the repository, offline) to `<dir>/<target>/<hash>`. Run through
//! `extract-seeds.sh`, which minimizes the result into `fuzz/corpus`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

fn write_all(dir: &Path, seeds: Vec<(&'static str, Vec<u8>)>) -> std::io::Result<()> {
    for (target, input) in seeds {
        let mut hasher = DefaultHasher::new();
        input.hash(&mut hasher);
        let target_dir = dir.join(target);
        std::fs::create_dir_all(&target_dir)?;
        std::fs::write(target_dir.join(format!("{:016x}", hasher.finish())), input)?;
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let dir = PathBuf::from(std::env::args().nth(1).expect("usage: extract_seeds <dir>"));
    write_all(&dir, vpn_ipsec::testing::fuzz::seeds())?;
    write_all(&dir, vpn_openvpn::testing::fuzz::seeds())?;
    write_all(&dir, vpn_fortissl::testing::fuzz::seeds())?;
    write_all(&dir, vpn_wireguard::testing::fuzz::seeds())?;
    write_all(&dir, vpn_netstack::testing::fuzz::seeds())?;
    write_all(&dir, vpn_client::testing::fuzz::seeds())?;
    write_all(&dir, vpn_sstp::testing::fuzz::seeds())?;
    write_all(&dir, vpn_anyconnect::testing::fuzz::seeds())?;
    write_all(&dir, vpn_l2tp::testing::fuzz::seeds())?;
    write_all(&dir, vpn_ppp_eap::testing::fuzz::seeds())?;
    write_all(&dir, vpn_trust::testing::fuzz::seeds())?;
    Ok(())
}
