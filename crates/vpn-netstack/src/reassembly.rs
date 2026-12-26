//! Reassembly of inbound IPv4 and IPv6 fragments.
//!
//! A sender inside the tunnel fragments when the path it knows is narrower than the
//! tunnel MTU, for example after a gateway reported that an encapsulated packet did not
//! fit. smoltcp drops IPv6 fragments, and its IPv4 reassembly keeps a lost fragment's
//! slot for a minute without ever giving it to a newer packet, so fragments are joined
//! here, before smoltcp sees them.
//!
//! Memory is bounded whatever the peer sends: the oldest incomplete packet makes room for
//! a new one. An overlapping fragment discards what was received of its packet, for both
//! versions, because no sender produces one. Like Linux, and unlike RFC 5722, nothing
//! remembers the packet after that, so its later fragments begin a new one. Whoever can
//! forge a fragment could also have sent it first.

use std::collections::VecDeque;

use bytes::{Bytes, BytesMut};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{IpProtocol, Ipv4Address, Ipv4Packet, Ipv6Address, Ipv6Packet};

/// Incomplete packets held at once.
const MAX_PACKETS: usize = 64;
/// Bytes of received fragments held at once, headers included.
const MAX_BYTES: usize = 1024 * 1024;
/// Fragments of one packet: a full 64 KiB packet at the smallest accepted MTU.
const MAX_FRAGMENTS: usize = 128;
/// Largest payload length either IP header can state.
const MAX_LEN: usize = u16::MAX as usize;
/// How long a packet may stay incomplete, as on Linux.
const TIMEOUT: Duration = Duration::from_secs(30);

const IPV6_HEADER: usize = 40;
const FRAGMENT_HEADER: usize = 8;

/// What identifies the packet a fragment belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    V4(Ipv4Address, Ipv4Address, IpProtocol, u16),
    V6(Ipv6Address, Ipv6Address, u32),
}

/// One received fragment, still in its packet.
struct Fragment {
    packet: Bytes,
    /// Where the fragment's data starts in `packet`.
    data: usize,
    /// Where that data belongs in the original payload.
    offset: usize,
    more: bool,
}

impl Fragment {
    fn data(&self) -> &[u8] {
        &self.packet[self.data..]
    }

    fn end(&self) -> usize {
        self.offset + self.packet.len() - self.data
    }
}

struct Pending {
    key: Key,
    since: Instant,
    /// Sorted by offset, without overlaps.
    fragments: Vec<Fragment>,
}

impl Pending {
    /// Adds a fragment; false when the packet can no longer be trusted or completed.
    fn insert(&mut self, new: Fragment) -> bool {
        let at = self
            .fragments
            .partition_point(|held| held.offset < new.offset);
        if let Some(held) = self.fragments.get(at)
            && held.offset == new.offset
            && held.more == new.more
            && held.data() == new.data()
        {
            return true; // The network duplicated it.
        }
        let after_previous = at == 0 || self.fragments[at - 1].end() <= new.offset;
        let before_next = self
            .fragments
            .get(at)
            .is_none_or(|next| new.more && new.end() <= next.offset);
        let follows_last = at > 0 && !self.fragments[at - 1].more;
        if !after_previous || !before_next || follows_last || self.fragments.len() == MAX_FRAGMENTS
        {
            return false;
        }
        self.fragments.insert(at, new);
        true
    }

    fn is_complete(&self) -> bool {
        let mut end = 0;
        for fragment in &self.fragments {
            if fragment.offset != end {
                return false;
            }
            end = fragment.end();
        }
        self.fragments.last().is_some_and(|last| !last.more)
    }

    /// The original packet, with the first fragment's header.
    fn join(&self) -> Option<Bytes> {
        let first = self.fragments.first()?;
        let len = self.fragments.last()?.end();
        let header = match self.key {
            Key::V4(..) => first.data,
            Key::V6(..) => IPV6_HEADER,
        };
        let mut out = BytesMut::with_capacity(header + len);
        out.extend_from_slice(&first.packet[..header]);
        for fragment in &self.fragments {
            out.extend_from_slice(fragment.data());
        }
        match self.key {
            Key::V4(..) => {
                let total = u16::try_from(out.len()).ok()?;
                let mut ip = Ipv4Packet::new_unchecked(&mut out[..]);
                ip.set_total_len(total);
                ip.set_more_frags(false);
                ip.set_frag_offset(0);
                ip.fill_checksum();
            }
            Key::V6(..) => {
                let next = first.packet[IPV6_HEADER];
                let mut ip = Ipv6Packet::new_unchecked(&mut out[..]);
                ip.set_payload_len(u16::try_from(len).ok()?);
                ip.set_next_header(next.into());
            }
        }
        Some(out.freeze())
    }
}

/// What to do with an inbound packet.
pub(crate) enum Inbound {
    /// A whole packet, as received or joined from fragments; `discarded` fragments of
    /// other packets were given up.
    Packet { packet: Bytes, discarded: usize },
    /// A fragment was kept; `discarded` earlier ones were given up.
    Held { discarded: usize },
    /// A fragment was refused; `discarded` counts it and the ones given up with it.
    Refused { discarded: usize },
}

/// Joins fragments of the packets one tunnel delivers.
#[derive(Default)]
pub(crate) struct Reassembler {
    /// Oldest first.
    pending: VecDeque<Pending>,
    bytes: usize,
}

impl Reassembler {
    /// Takes a plausible IP packet (see [`vpn_core::is_plausible_ip_packet`]).
    pub(crate) fn push(&mut self, packet: Bytes, now: Instant) -> Inbound {
        let (key, fragment) = match parse(packet) {
            Parsed::Whole(packet) => {
                return Inbound::Packet {
                    packet,
                    discarded: 0,
                };
            }
            Parsed::Malformed => return Inbound::Refused { discarded: 1 },
            Parsed::Fragment(key, fragment) => (key, fragment),
        };
        let mut discarded = 0;
        while self
            .pending
            .front()
            .is_some_and(|oldest| oldest.since + TIMEOUT <= now)
        {
            discarded += self.remove(0);
        }
        // An IPv6 packet of a single fragment stands alone, even when its identifier is
        // that of a packet still incomplete (RFC 6946).
        if fragment.offset == 0 && !fragment.more {
            let alone = Pending {
                key,
                since: now,
                fragments: vec![fragment],
            };
            return match alone.join() {
                Some(packet) => Inbound::Packet { packet, discarded },
                None => Inbound::Refused {
                    discarded: discarded + 1,
                },
            };
        }
        let size = fragment.packet.len();
        let index = self.pending.iter().position(|held| held.key == key);
        let index = index.unwrap_or_else(|| {
            self.pending.push_back(Pending {
                key,
                since: now,
                fragments: Vec::new(),
            });
            self.pending.len() - 1
        });
        let held = &mut self.pending[index];
        let before = held.fragments.len();
        if !held.insert(fragment) {
            discarded += self.remove(index) + 1;
            return Inbound::Refused { discarded };
        }
        if held.fragments.len() > before {
            self.bytes += size;
        }
        if held.is_complete() {
            let joined = held.join();
            let fragments = self.remove(index);
            return match joined {
                Some(packet) => Inbound::Packet { packet, discarded },
                None => Inbound::Refused {
                    discarded: discarded + fragments,
                },
            };
        }
        while self.pending.len() > MAX_PACKETS || self.bytes > MAX_BYTES {
            discarded += self.remove(0);
        }
        Inbound::Held { discarded }
    }

    pub(crate) fn clear(&mut self) {
        self.pending.clear();
        self.bytes = 0;
    }

    /// Drops a pending packet; returns how many fragments it held.
    fn remove(&mut self, index: usize) -> usize {
        let Some(gone) = self.pending.remove(index) else {
            return 0;
        };
        self.bytes -= gone.fragments.iter().map(|f| f.packet.len()).sum::<usize>();
        gone.fragments.len()
    }
}

enum Parsed {
    Whole(Bytes),
    Fragment(Key, Fragment),
    Malformed,
}

fn parse(packet: Bytes) -> Parsed {
    match packet[0] >> 4 {
        4 => parse_v4(packet),
        _ => parse_v6(packet),
    }
}

/// A copy of the first `len` bytes. A fragment may be a slice of a much larger buffer, which
/// it would keep in memory without [`MAX_BYTES`] counting it.
fn copied(packet: &Bytes, len: usize) -> Bytes {
    Bytes::copy_from_slice(&packet[..len.min(packet.len())])
}

fn parse_v4(packet: Bytes) -> Parsed {
    // smoltcp reports what is wrong with a packet that does not parse.
    let Ok(ip) = Ipv4Packet::new_checked(&packet[..]) else {
        return Parsed::Whole(packet);
    };
    if !ip.more_frags() && ip.frag_offset() == 0 {
        return Parsed::Whole(packet);
    }
    if !ip.verify_checksum() {
        return Parsed::Malformed;
    }
    let key = Key::V4(ip.src_addr(), ip.dst_addr(), ip.next_header(), ip.ident());
    let (data, offset) = (usize::from(ip.header_len()), usize::from(ip.frag_offset()));
    let (more, total) = (ip.more_frags(), usize::from(ip.total_len()));
    let packet = copied(&packet, total);
    checked(key, data, packet, offset, more, MAX_LEN - data)
}

fn parse_v6(packet: Bytes) -> Parsed {
    let Ok(ip) = Ipv6Packet::new_checked(&packet[..]) else {
        return Parsed::Whole(packet);
    };
    // Senders put the Fragment header first unless they also send hop-by-hop or routing
    // headers, which smoltcp does not accept in front of a transport either.
    if ip.next_header() != IpProtocol::Ipv6Frag {
        return Parsed::Whole(packet);
    }
    let (src, dst) = (ip.src_addr(), ip.dst_addr());
    let total = ip.total_len();
    let packet = copied(&packet, total);
    let data = IPV6_HEADER + FRAGMENT_HEADER;
    if packet.len() < data {
        return Parsed::Malformed;
    }
    let field = u16::from_be_bytes([packet[42], packet[43]]);
    let ident = u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]]);
    let (offset, more) = (usize::from(field & !7), field & 1 == 1);
    checked(
        Key::V6(src, dst, ident),
        data,
        packet,
        offset,
        more,
        MAX_LEN,
    )
}

/// Applies the rules both versions share. `max` is the longest payload the joined packet
/// can state.
fn checked(key: Key, data: usize, packet: Bytes, offset: usize, more: bool, max: usize) -> Parsed {
    let len = packet.len() - data;
    // Only a packet's last fragment may have a length that is no multiple of eight. An
    // empty one is meaningful only as an IPv6 packet of its own (RFC 6946).
    let bad_length = (more && !len.is_multiple_of(8)) || (len == 0 && (more || offset > 0));
    if bad_length || offset + len > max {
        return Parsed::Malformed;
    }
    Parsed::Fragment(
        key,
        Fragment {
            packet,
            data,
            offset,
            more,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Instant = Instant::from_micros_const(0);

    /// Splits `payload` into IPv4 fragments of at most `size` data bytes.
    fn v4(ident: u16, payload: &[u8], size: usize) -> Vec<Bytes> {
        split(payload, size, |offset, more, data| {
            let mut out = vec![0u8; 20 + data.len()];
            let mut ip = Ipv4Packet::new_unchecked(&mut out[..]);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len((20 + data.len()) as u16);
            ip.set_ident(ident);
            ip.set_more_frags(more);
            ip.set_frag_offset(offset as u16);
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Udp);
            ip.set_src_addr(Ipv4Address::new(10, 0, 0, 1));
            ip.set_dst_addr(Ipv4Address::new(10, 0, 0, 2));
            ip.payload_mut().copy_from_slice(data);
            ip.fill_checksum();
            out
        })
    }

    fn v6(ident: u32, payload: &[u8], size: usize) -> Vec<Bytes> {
        split(payload, size, |offset, more, data| {
            let mut out = vec![0u8; 48 + data.len()];
            let mut ip = Ipv6Packet::new_unchecked(&mut out[..]);
            ip.set_version(6);
            ip.set_payload_len((8 + data.len()) as u16);
            ip.set_next_header(IpProtocol::Ipv6Frag);
            ip.set_hop_limit(64);
            out[40] = 17;
            out[42..44].copy_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
            out[44..48].copy_from_slice(&ident.to_be_bytes());
            out[48..].copy_from_slice(data);
            out
        })
    }

    fn split(
        payload: &[u8],
        size: usize,
        build: impl Fn(usize, bool, &[u8]) -> Vec<u8>,
    ) -> Vec<Bytes> {
        let last = payload.len().div_ceil(size) - 1;
        payload
            .chunks(size)
            .enumerate()
            .map(|(i, data)| build(i * size, i < last, data).into())
            .collect()
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// A fragment cut out of a large read buffer must not keep that buffer in memory.
    #[test]
    fn a_held_fragment_lets_go_of_the_buffer_it_came_in() {
        for fragment in [
            v4(7, &payload(64), 32).remove(0),
            v6(7, &payload(64), 32).remove(0),
        ] {
            let mut read = fragment.to_vec();
            read.resize(16 * 1024, 0);
            let buffer = Bytes::from(read);
            let packet = buffer.slice(..fragment.len());
            let mut r = Reassembler::default();
            assert!(matches!(r.push(packet, NOW), Inbound::Held { .. }));
            assert!(buffer.is_unique());
        }
    }

    fn joined(r: &mut Reassembler, fragments: impl IntoIterator<Item = Bytes>) -> Vec<Bytes> {
        fragments
            .into_iter()
            .filter_map(|f| match r.push(f, NOW) {
                Inbound::Packet { packet: p, .. } => Some(p),
                _ => None,
            })
            .collect()
    }

    fn is_empty(r: &Reassembler) -> bool {
        r.pending.is_empty() && r.bytes == 0
    }

    #[test]
    fn fragments_join_in_any_order_and_leave_nothing_behind() {
        let data = payload(3000);
        let mut r = Reassembler::default();
        for reverse in [false, true] {
            let (mut four, mut six) = (v4(7, &data, 1336), v6(7, &data, 1336));
            assert_eq!(four.len(), 3);
            if reverse {
                four.reverse();
                six.reverse();
            }
            let out = joined(&mut r, four);
            let ip = Ipv4Packet::new_checked(&out[0][..]).unwrap();
            assert!(ip.verify_checksum() && !ip.more_frags() && ip.frag_offset() == 0);
            assert_eq!((out.len(), ip.payload()), (1, &data[..]));
            let out = joined(&mut r, six);
            let ip = Ipv6Packet::new_checked(&out[0][..]).unwrap();
            assert_eq!(ip.next_header(), IpProtocol::Udp);
            assert_eq!((out.len(), ip.payload()), (1, &data[..]));
        }
        assert!(is_empty(&r));
    }

    #[test]
    fn packets_with_different_identifiers_do_not_mix() {
        let (a, b) = (payload(2000), vec![9u8; 2000]);
        let mut r = Reassembler::default();
        let mixed = v4(1, &a, 1000).into_iter().zip(v4(2, &b, 1000));
        let out = joined(&mut r, mixed.flat_map(|(x, y)| [x, y]));
        assert_eq!(out.len(), 2);
        assert_eq!((&out[0][20..], &out[1][20..]), (&a[..], &b[..]));
    }

    #[test]
    fn a_duplicate_is_harmless_and_an_overlap_discards_the_packet() {
        let data = payload(2400);
        let mut r = Reassembler::default();
        let f = v4(1, &data, 800);
        let out = joined(&mut r, [&f[0], &f[0], &f[2], &f[1]].map(Bytes::clone));
        assert_eq!(out.len(), 1);

        // Same place, other content; and a piece that reaches into its neighbour.
        for forged in [v4(1, &vec![0; 2400], 800), v4(1, &data, 1200)] {
            let fragments = [f[0].clone(), forged[0].clone(), f[1].clone(), f[2].clone()];
            assert!(joined(&mut r, fragments).is_empty());
            r.clear();
        }
        // Data behind the last fragment, whichever arrives first.
        let long = v4(1, &payload(3200), 800);
        assert!(joined(&mut r, [f[2].clone(), long[3].clone()]).is_empty());
        assert!(is_empty(&r));
        assert!(joined(&mut r, [long[3].clone(), f[2].clone()]).is_empty());
        assert!(is_empty(&r));
    }

    #[test]
    fn malformed_fragments_are_refused() {
        let mut r = Reassembler::default();
        let mut odd = v4(1, &payload(1001), 1001).remove(0).to_vec();
        let mut ip = Ipv4Packet::new_unchecked(&mut odd[..]);
        ip.set_more_frags(true);
        ip.fill_checksum();
        let mut past_the_end = v4(1, &payload(800), 800).remove(0).to_vec();
        let mut ip = Ipv4Packet::new_unchecked(&mut past_the_end[..]);
        ip.set_frag_offset(65528);
        ip.fill_checksum();
        let mut bad_checksum = v4(1, &payload(1600), 800).remove(0).to_vec();
        bad_checksum[10] ^= 1;
        let mut short = v6(1, &payload(1600), 800).remove(0).to_vec();
        short.truncate(44);
        short[4..6].copy_from_slice(&4u16.to_be_bytes());
        for packet in [odd, past_the_end, bad_checksum, short] {
            assert!(matches!(
                r.push(packet.into(), NOW),
                Inbound::Refused { discarded: 1 }
            ));
        }
        assert!(is_empty(&r));
    }

    #[test]
    fn a_lost_fragment_expires_and_never_blocks_newer_packets() {
        let mut r = Reassembler::default();
        for ident in 0..1000 {
            assert!(joined(&mut r, v4(ident, &payload(2000), 1000).into_iter().take(1)).is_empty());
            assert!(r.pending.len() <= MAX_PACKETS);
        }
        assert_eq!(joined(&mut r, v4(5000, &payload(2000), 1000)).len(), 1);
        let incomplete = r.pending.len();
        let late = v4(5001, &payload(2000), 1000).remove(0);
        let Inbound::Held { discarded } = r.push(late, NOW + TIMEOUT) else {
            panic!("a first fragment is held")
        };
        assert_eq!(discarded, incomplete);
        assert_eq!(r.pending.len(), 1);
    }

    #[test]
    fn held_bytes_stay_bounded() {
        let mut r = Reassembler::default();
        for ident in 0..100 {
            let mut fragments = v4(ident, &payload(60_000), 1400);
            fragments.pop();
            assert!(joined(&mut r, fragments).is_empty());
            assert!(r.bytes <= MAX_BYTES);
        }
        r.clear();
        assert!(is_empty(&r));
    }

    #[test]
    fn bytes_behind_a_fragment_are_not_kept() {
        let mut r = Reassembler::default();
        for fragments in [v4(1, &payload(1600), 800), v6(1, &payload(1600), 800)] {
            let len = fragments[0].len();
            let mut padded = fragments[0].to_vec();
            padded.resize(9000, 0);
            let padded = Bytes::from(padded);
            let buffer = padded.as_ptr_range();
            assert!(matches!(r.push(padded, NOW), Inbound::Held { .. }));
            let held = &r.pending.back().unwrap().fragments[0].packet;
            assert_eq!(held.len(), len);
            assert!(!buffer.contains(&held.as_ptr()), "holds the padded buffer");
        }
    }

    #[test]
    fn a_single_fragment_packet_leaves_an_incomplete_one_alone() {
        let mut r = Reassembler::default();
        let (long, short) = (payload(1600), payload(80));
        let parts = v6(7, &long, 800);
        let alone = v6(7, &short, 800).remove(0);
        let out = joined(&mut r, [parts[0].clone(), alone, parts[1].clone()]);
        assert_eq!(out.len(), 2);
        assert_eq!((&out[0][40..], &out[1][40..]), (&short[..], &long[..]));
        assert!(is_empty(&r));
    }

    #[test]
    fn fragments_that_expire_while_a_packet_completes_are_counted() {
        let mut r = Reassembler::default();
        joined(&mut r, v4(1, &payload(2400), 800).into_iter().take(2));
        let new = v4(2, &payload(1600), 800);
        let later = NOW + Duration::from_secs(20);
        assert!(matches!(
            r.push(new[0].clone(), later),
            Inbound::Held { discarded: 0 }
        ));
        let Inbound::Packet { discarded, .. } = r.push(new[1].clone(), NOW + TIMEOUT) else {
            panic!("the second packet is complete")
        };
        assert_eq!(discarded, 2);
    }
}
