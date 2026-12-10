//! Ephemeral and bound local port tracking for TCP and UDP sockets.

use std::collections::HashSet;

/// First port of the IANA dynamic range.
const FIRST: u16 = 49152;
/// Last port of the IANA dynamic range.
const LAST: u16 = 65535;
/// Number of ports in `FIRST..=LAST`.
const COUNT: u16 = LAST - FIRST + 1;

/// Hands out ports from 49152..=65535, starting at a random offset.
pub(crate) struct PortAllocator {
    next: u16,
    in_use: HashSet<u16>,
}

impl PortAllocator {
    /// Creates an allocator whose first candidate is drawn from the OS RNG.
    pub(crate) fn new() -> Self {
        Self {
            next: random_ephemeral_port(),
            in_use: HashSet::new(),
        }
    }

    /// Creates an allocator whose first candidate is `start`.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn with_start(start: u16) -> Self {
        assert!(start >= FIRST, "start {start} below {FIRST}");
        Self {
            next: start,
            in_use: HashSet::new(),
        }
    }

    /// Reserves the next free port, or `None` when every port is in use.
    pub(crate) fn allocate(&mut self) -> Option<u16> {
        let mut port = self.next;
        for _ in 0..COUNT {
            if self.in_use.insert(port) {
                self.next = following(port);
                return Some(port);
            }
            port = following(port);
        }
        None
    }

    /// Returns `port` to the pool.
    pub(crate) fn release(&mut self, port: u16) {
        self.in_use.remove(&port);
    }
}

/// Family- and stack-scoped UDP port reservations.
///
/// Separate from TCP [`PortAllocator`]. Ephemeral allocations draw a fresh OS-random
/// starting port on each call and probe linearly across the dynamic range without
/// unbounded retries.
#[derive(Default)]
pub(crate) struct UdpPortTable {
    in_use: HashSet<u16>,
}

impl UdpPortTable {
    /// Reserves an explicit non-zero port; returns `false` if zero or already reserved.
    pub(crate) fn reserve_specific(&mut self, port: u16) -> bool {
        port != 0 && self.in_use.insert(port)
    }

    /// Allocates an ephemeral port from `49152..=65535`, drawing a fresh OS-random
    /// starting point on every call.
    pub(crate) fn allocate_ephemeral(&mut self) -> Option<u16> {
        self.allocate_from(random_ephemeral_port())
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

    /// Releases a previously reserved UDP port.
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
        let mut ports = PortAllocator::new();
        let mut seen = HashSet::new();
        for _ in 0..16384 {
            let port = ports.allocate().expect("port available");
            assert!((FIRST..=LAST).contains(&port));
            assert!(seen.insert(port), "port {port} allocated twice");
        }
        assert_eq!(ports.allocate(), None);
    }

    #[test]
    fn release_then_reallocate() {
        let mut ports = PortAllocator::with_start(50000);
        for _ in 0..16384 {
            ports.allocate().expect("port available");
        }
        ports.release(60000);
        assert_eq!(ports.allocate(), Some(60000));
    }

    #[test]
    fn wraps_from_top() {
        let mut ports = PortAllocator::with_start(65535);
        assert_eq!(ports.allocate(), Some(65535));
        assert_eq!(ports.allocate(), Some(49152));
    }

    #[test]
    fn random_start_in_range() {
        let ports = PortAllocator::new();
        assert!((FIRST..=LAST).contains(&ports.next));
    }

    #[test]
    fn udp_table_specific_and_ephemeral() {
        let mut table = UdpPortTable::default();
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
