//! Ephemeral and bound local port tracking for TCP and UDP sockets.

use std::collections::HashSet;

/// First port of the IANA dynamic range.
const FIRST: u16 = 49152;
/// Last port of the IANA dynamic range.
const LAST: u16 = 65535;
/// Number of ports in `FIRST..=LAST`.
const COUNT: u16 = LAST - FIRST + 1;

/// Local port reservations of one transport, for UDP also of one family.
///
/// Every ephemeral port is drawn from the OS RNG, so that a peer cannot tell the port of
/// one connection from that of another; the search for a free one is bounded.
pub(crate) struct PortTable {
    in_use: HashSet<u16>,
    /// Draws the first candidate of an ephemeral port; fixed when an input must replay.
    draw: fn() -> u16,
}

impl Default for PortTable {
    fn default() -> Self {
        Self::drawing(random_ephemeral_port)
    }
}

impl PortTable {
    /// A table whose ephemeral ports start at what `draw` returns, within `FIRST..=LAST`.
    pub(crate) fn drawing(draw: fn() -> u16) -> Self {
        Self {
            in_use: HashSet::new(),
            draw,
        }
    }

    /// Reserves an explicit non-zero port; returns `false` if zero or already reserved.
    pub(crate) fn reserve_specific(&mut self, port: u16) -> bool {
        port != 0 && self.in_use.insert(port)
    }

    /// Allocates an ephemeral port from `49152..=65535`, drawing a fresh OS-random
    /// starting point on every call.
    pub(crate) fn allocate_ephemeral(&mut self) -> Option<u16> {
        self.allocate_from((self.draw)())
    }

    /// Linearly probes at most `COUNT` ports starting at `start` within `FIRST..=LAST`.
    fn allocate_from(&mut self, start: u16) -> Option<u16> {
        let mut port = start;
        for _ in 0..COUNT {
            if self.in_use.insert(port) {
                return Some(port);
            }
            port = following(port);
        }
        None
    }

    /// Releases a reserved port.
    pub(crate) fn release(&mut self, port: u16) {
        self.in_use.remove(&port);
    }
}

/// Draws a uniformly distributed port in `FIRST..=LAST` from the OS RNG.
fn random_ephemeral_port() -> u16 {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    FIRST + (u16::from_le_bytes(b) % COUNT)
}

/// The port after `port`, wrapping from 65535 back to 49152.
fn following(port: u16) -> u16 {
    if port == LAST { FIRST } else { port + 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_all_16384_then_fails() {
        let mut ports = PortTable::default();
        for _ in 0..16384 {
            let port = ports.allocate_ephemeral().expect("port available");
            assert!((FIRST..=LAST).contains(&port));
        }
        assert_eq!(ports.allocate_ephemeral(), None);
        ports.release(60000);
        assert_eq!(ports.allocate_ephemeral(), Some(60000));
    }

    #[test]
    fn the_search_wraps_from_the_top() {
        let mut ports = PortTable::default();
        assert_eq!(ports.allocate_from(65535), Some(65535));
        assert_eq!(ports.allocate_from(65535), Some(49152));
    }

    /// The chance that fifty random ports hold three neighbours in a row is below 1e-6.
    #[test]
    fn ephemeral_ports_are_no_sequence() {
        let mut ports = PortTable::default();
        let drawn: Vec<u16> = (0..50)
            .map(|_| ports.allocate_ephemeral().expect("port available"))
            .collect();
        assert!(
            !drawn
                .windows(3)
                .any(|w| w[1] == following(w[0]) && w[2] == following(w[1])),
            "{drawn:?}"
        );
    }

    #[test]
    fn specific_and_ephemeral() {
        let mut table = PortTable::default();
        assert!(!table.reserve_specific(0));
        assert!(table.reserve_specific(5353));
        assert!(!table.reserve_specific(5353));
        table.release(5353);
        assert!(table.reserve_specific(5353));

        for _ in 0..16384 {
            let p = table.allocate_ephemeral().expect("ephemeral port");
            assert!((FIRST..=LAST).contains(&p));
        }
        assert_eq!(table.allocate_ephemeral(), None);
        table.release(60001);
        assert_eq!(table.allocate_ephemeral(), Some(60001));
    }
}
