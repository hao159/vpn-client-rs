//! Helpers shared by local TCP proxies built on the client.

use std::net::SocketAddr;

use crate::Error;

/// Accepts only loopback listen addresses: a proxy listener would otherwise expose the
/// tunnel to every host that can reach this machine.
pub fn ensure_loopback(addr: SocketAddr) -> Result<(), Error> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(Error::Profile(
            "--listen must be a loopback address (non-loopback listeners are not supported)".into(),
        ))
    }
}
