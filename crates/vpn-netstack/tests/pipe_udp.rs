//! UDP datagram sockets over in-memory packet channels.

mod support;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use smoltcp::wire::{Ipv4Packet, UdpPacket};
use tokio::sync::Barrier;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use vpn_core::{DEFAULT_PACKET_CAPACITY, TunnelConfig};
use vpn_netstack::{NetStack, NetStackConfig, NetStackError};

use support::{assert_pending, bridged_pipe, pattern, pipe, raw_udp_v4};

const LIMIT: Duration = Duration::from_secs(20);
const A_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const B_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const A_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const B_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

fn v4_config(addr: &str, mtu: u16) -> NetStackConfig {
    NetStackConfig::from_tunnel(&TunnelConfig {
        addresses: vec![addr.parse().expect("valid v4 net")],
        dns: Vec::new(),
        mtu,
        routes: Vec::new(),
    })
}

fn dual_config(v4: &str, v6: &str, mtu: u16) -> NetStackConfig {
    NetStackConfig::from_tunnel(&TunnelConfig {
        addresses: vec![
            v4.parse().expect("valid v4 net"),
            v6.parse().expect("valid v6 net"),
        ],
        dns: Vec::new(),
        mtu,
        routes: Vec::new(),
    })
}

fn extract_v4_udp_payload(packet: &[u8]) -> Option<Vec<u8>> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    Some(udp.payload().to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv4_and_ipv6_payload_boundaries() {
    timeout(LIMIT, async {
        const MTU: u16 = 1280;
        let (a_pkts, b_pkts) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(dual_config("10.0.0.2/24", "fd00::2/64", MTU), a_pkts)
            .expect("spawn A");
        let b = NetStack::spawn(dual_config("10.0.0.1/24", "fd00::1/64", MTU), b_pkts)
            .expect("spawn B");

        // Wildcard binds resolve to concrete stack addresses; same port allowed across families.
        let a_v4 = a
            .udp_bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 5000)))
            .expect("bind A v4");
        let a_v6 = a
            .udp_bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 5000)))
            .expect("bind A v6 on same port");
        assert_eq!(a_v4.local_addr(), SocketAddr::from((A_V4, 5000)));
        assert_eq!(a_v6.local_addr(), SocketAddr::from((A_V6, 5000)));

        let b_v4 = b
            .udp_bind(SocketAddr::from((B_V4, 6000)))
            .expect("bind B v4");
        let b_v6 = b
            .udp_bind(SocketAddr::from((B_V6, 6000)))
            .expect("bind B v6");

        // IPv4 boundary: mtu - 28 succeeds, mtu - 27 rejected before queueing.
        let max_v4 = usize::from(MTU) - 28;
        let too_big_v4 = vec![0xAA; max_v4 + 1];
        assert!(matches!(
            a_v4.send_to(&too_big_v4, b_v4.local_addr()).await,
            Err(NetStackError::DatagramTooLarge { len, max }) if len == max_v4 + 1 && max == max_v4
        ));
        let ok_v4 = pattern(1, max_v4);
        assert_eq!(
            a_v4.send_to(&ok_v4, b_v4.local_addr())
                .await
                .expect("send max v4"),
            max_v4
        );
        let mut buf = vec![0u8; max_v4];
        let (n, src) = b_v4.recv_from(&mut buf).await.expect("recv max v4");
        assert_eq!(n, max_v4);
        assert_eq!(src, a_v4.local_addr());
        assert_eq!(buf, ok_v4);

        // IPv6 boundary: mtu - 48 succeeds, mtu - 47 rejected before queueing.
        let max_v6 = usize::from(MTU) - 48;
        let too_big_v6 = vec![0xBB; max_v6 + 1];
        assert!(matches!(
            a_v6.send_to(&too_big_v6, b_v6.local_addr()).await,
            Err(NetStackError::DatagramTooLarge { len, max }) if len == max_v6 + 1 && max == max_v6
        ));
        let ok_v6 = pattern(2, max_v6);
        assert_eq!(
            a_v6.send_to(&ok_v6, b_v6.local_addr())
                .await
                .expect("send max v6"),
            max_v6
        );
        let mut buf6 = vec![0u8; max_v6];
        let (n6, src6) = b_v6.recv_from(&mut buf6).await.expect("recv max v6");
        assert_eq!(n6, max_v6);
        assert_eq!(src6, a_v6.local_addr());
        assert_eq!(buf6, ok_v6);

        // Cross-family sends rejected.
        assert!(matches!(
            a_v4.send_to(b"x", b_v6.local_addr()).await,
            Err(NetStackError::AddressFamily(_))
        ));
        assert!(matches!(
            a_v6.send_to(b"x", b_v4.local_addr()).await,
            Err(NetStackError::AddressFamily(_))
        ));
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_datagram_and_source_endpoint() {
    timeout(LIMIT, async {
        let (a_pkts, b_pkts) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1420), a_pkts).expect("spawn A");
        let b = NetStack::spawn(v4_config("10.0.0.1/24", 1420), b_pkts).expect("spawn B");

        let a_sock = a
            .udp_bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
            .expect("bind A ephemeral");
        assert_eq!(a_sock.local_addr().ip(), IpAddr::V4(A_V4));
        assert_ne!(a_sock.local_addr().port(), 0);

        let b_sock = b.udp_bind(SocketAddr::from((B_V4, 7007))).expect("bind B");

        assert_eq!(
            a_sock
                .send_to(b"", b_sock.local_addr())
                .await
                .expect("send empty"),
            0
        );
        let mut buf = [0xFFu8; 16];
        let (n, src) = b_sock.recv_from(&mut buf).await.expect("recv empty");
        assert_eq!(n, 0);
        assert_eq!(src, a_sock.local_addr());
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_buffer_consumes_and_reports_truncation() {
    timeout(LIMIT, async {
        let (a_pkts, b_pkts) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1420), a_pkts).expect("spawn A");
        let b = NetStack::spawn(v4_config("10.0.0.1/24", 1420), b_pkts).expect("spawn B");

        let a_sock = a.udp_bind(SocketAddr::from((A_V4, 0))).expect("bind A");
        let b_sock = b.udp_bind(SocketAddr::from((B_V4, 7008))).expect("bind B");

        a_sock
            .send_to(b"0123456789abcdef", b_sock.local_addr())
            .await
            .expect("send first");
        a_sock
            .send_to(b"next-ok", b_sock.local_addr())
            .await
            .expect("send second");

        let mut short = [0u8; 8];
        let err = b_sock.recv_from(&mut short).await.unwrap_err();
        assert!(
            matches!(
                err,
                NetStackError::DatagramTruncated {
                    actual: 16,
                    capacity: 8
                }
            ),
            "expected truncation error, got {err:?}"
        );

        let mut enough = [0u8; 32];
        let (n, src) = b_sock.recv_from(&mut enough).await.expect("recv second");
        assert_eq!(&enough[..n], b"next-ok");
        assert_eq!(src, a_sock.local_addr());
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_fits_and_an_overflow_drops_the_new_datagram() {
    timeout(LIMIT, async {
        let (a_pkts, b_pkts) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1420), a_pkts).expect("spawn A");
        let b = NetStack::spawn(v4_config("10.0.0.1/24", 1420), b_pkts).expect("spawn B");

        let a_sock = a.udp_bind(SocketAddr::from((A_V4, 0))).expect("bind A");
        let b_sock = b.udp_bind(SocketAddr::from((B_V4, 7009))).expect("bind B");

        // A burst of full datagrams before the receiver reads: 256 fit, and
        // the memory stays bounded, so the next one is dropped.
        const PLACES: u16 = 256;
        let payload = |i: u16| {
            let mut data = vec![0x5a; 1420 - 28];
            data[..2].copy_from_slice(&i.to_be_bytes());
            data
        };
        for i in 0..=PLACES {
            a_sock
                .send_to(&payload(i), b_sock.local_addr())
                .await
                .expect("send");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;

        let mut buf = [0u8; 1500];
        for i in 0..PLACES {
            let (n, _) = b_sock.recv_from(&mut buf).await.expect("recv queued");
            assert_eq!(buf[..n], payload(i), "datagram {i}");
        }
        assert!(
            timeout(Duration::from_millis(100), b_sock.recv_from(&mut buf))
                .await
                .is_err(),
            "the datagram after a full queue should have been dropped"
        );
    })
    .await
    .expect("test timed out");
}

/// On one thread the reader runs only when the stack lets it, so the stack must do so
/// between two batches.
#[tokio::test]
async fn a_burst_of_several_batches_reaches_a_waiting_reader() {
    timeout(LIMIT, async {
        let (a_pkts, raw) = pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1420), a_pkts).expect("spawn A");
        let sock = a.udp_bind(SocketAddr::from((A_V4, 7010))).expect("bind A");
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            for i in 0..1000u16 {
                sock.recv_from(&mut buf).await.expect("recv");
                assert_eq!(buf[..2], i.to_be_bytes());
            }
        });
        tokio::task::yield_now().await;
        for i in 0..1000u16 {
            raw.tx
                .try_send(raw_udp_v4(B_V4, A_V4, 9, 7010, &i.to_be_bytes()))
                .expect("room in the channel");
        }
        reader.await.expect("reader");
    })
    .await
    .expect("datagrams were lost");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broadcast_and_multicast_filtered_by_local_address() {
    timeout(LIMIT, async {
        let (a_pkts, raw) = pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1420), a_pkts).expect("spawn A");
        let sock = a.udp_bind(SocketAddr::from((A_V4, 7010))).expect("bind A");

        // Inject broadcast, subnet-broadcast, multicast, then a real unicast datagram.
        raw.tx
            .send(raw_udp_v4(B_V4, Ipv4Addr::BROADCAST, 9000, 7010, b"bcast"))
            .await
            .expect("send bcast");
        raw.tx
            .send(raw_udp_v4(
                B_V4,
                Ipv4Addr::new(10, 0, 0, 255),
                9001,
                7010,
                b"subnet-bcast",
            ))
            .await
            .expect("send subnet bcast");
        raw.tx
            .send(raw_udp_v4(
                B_V4,
                Ipv4Addr::new(224, 0, 0, 1),
                9002,
                7010,
                b"mcast",
            ))
            .await
            .expect("send mcast");
        raw.tx
            .send(raw_udp_v4(B_V4, A_V4, 9003, 7010, b"unicast-only"))
            .await
            .expect("send unicast");

        let mut buf = [0u8; 64];
        let (n, src) = sock.recv_from(&mut buf).await.expect("recv unicast");
        assert_eq!(&buf[..n], b"unicast-only");
        assert_eq!(src, SocketAddr::from((B_V4, 9003)));
    })
    .await
    .expect("test timed out");
}

/// A sender that learned of a path narrower than the tunnel MTU fragments inside the
/// tunnel; the datagram still arrives, also one larger than the tunnel MTU.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fragmented_datagrams_arrive_whole() {
    timeout(LIMIT, async {
        let (a_pkts, raw) = pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1400), a_pkts).expect("spawn A");
        let sock = a.udp_bind(SocketAddr::from((A_V4, 7011))).expect("bind A");
        let mut buf = vec![0u8; 4096];
        for (ident, len) in [(1u16, 1372usize), (2, 4000)] {
            let payload = pattern(u64::from(ident), len);
            let whole = raw_udp_v4(B_V4, A_V4, 7, 7011, &payload);
            let data = &whole[20..];
            for (i, chunk) in data.chunks(1336).enumerate() {
                let mut packet = [&whole[..20], chunk].concat();
                let total = u16::try_from(packet.len()).unwrap();
                let mut ip = Ipv4Packet::new_unchecked(&mut packet[..]);
                ip.set_ident(ident);
                ip.set_dont_frag(false);
                ip.set_total_len(total);
                ip.set_more_frags((i + 1) * 1336 < data.len());
                ip.set_frag_offset(u16::try_from(i * 1336).unwrap());
                ip.fill_checksum();
                raw.tx.send(packet.into()).await.expect("send fragment");
            }
            let (n, from) = sock.recv_from(&mut buf).await.expect("recv");
            assert_eq!((n, from), (len, SocketAddr::from((B_V4, 7))));
            assert_eq!(&buf[..n], &payload[..]);
        }
        assert_eq!(a.dropped_inbound(), 0);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_duplicate_binds_and_port_release() {
    timeout(LIMIT, async {
        let (a_pkts, _raw) = pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1420), a_pkts).expect("spawn A");

        // Wrong IP on stack.
        assert!(matches!(
            a.udp_bind(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 99), 5000))),
            Err(NetStackError::InvalidAddress(_))
        ));
        // Unconfigured family.
        assert!(matches!(
            a.udp_bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))),
            Err(NetStackError::AddressFamily(_))
        ));
        // Unsupported IPv6 scope_id / flowinfo rejected before family check.
        assert!(matches!(
            a.udp_bind(SocketAddr::V6(SocketAddrV6::new(A_V6, 5000, 1, 0))),
            Err(NetStackError::InvalidAddress(_))
        ));
        assert!(matches!(
            a.udp_bind(SocketAddr::V6(SocketAddrV6::new(A_V6, 5000, 0, 2))),
            Err(NetStackError::InvalidAddress(_))
        ));

        // Duplicate same-family bind rejected; releasing via Drop allows immediate rebind.
        let s1 = a
            .udp_bind(SocketAddr::from((A_V4, 5123)))
            .expect("bind 5123");
        assert!(matches!(
            a.udp_bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 5123))),
            Err(NetStackError::AddressInUse(addr)) if addr == SocketAddr::from((A_V4, 5123))
        ));
        // Invalid send targets.
        assert!(matches!(
            s1.send_to(b"x", SocketAddr::from((B_V4, 0))).await,
            Err(NetStackError::InvalidAddress(_))
        ));
        assert!(matches!(
            s1.send_to(b"x", SocketAddr::from((Ipv4Addr::UNSPECIFIED, 53)))
                .await,
            Err(NetStackError::InvalidAddress(_))
        ));
        drop(s1);
        let _s2 = a
            .udp_bind(SocketAddr::from((A_V4, 5123)))
            .expect("rebind after drop");

        // Ephemeral port allocation draws ports in 49152..=65535 and avoids duplicates.
        let mut sockets = Vec::new();
        let mut ports = HashSet::new();
        for _ in 0..32 {
            let s = a
                .udp_bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
                .expect("ephemeral bind");
            let p = s.local_addr().port();
            assert!(p >= 49152);
            assert!(ports.insert(p), "duplicate ephemeral port {p}");
            sockets.push(s);
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn parent_cancellation_fences_new_admissions_without_stopping_existing_sockets() {
    timeout(LIMIT, async {
        let (packets, mut raw) = pipe(1);
        let parent = CancellationToken::new();
        let stack = NetStack::spawn_with_admission_cancel(
            v4_config("10.0.0.2/24", 1280),
            packets,
            parent.clone(),
        )
        .expect("spawn");
        let udp = stack
            .udp_bind(SocketAddr::from((A_V4, 0)))
            .expect("bind before parent cancellation");
        let remote = SocketAddr::from((B_V4, 53));

        parent.cancel();
        assert!(matches!(
            stack.udp_bind(SocketAddr::from((A_V4, 0))),
            Err(NetStackError::Closed)
        ));
        assert!(matches!(
            stack.tcp_listen(53).await,
            Err(NetStackError::Closed)
        ));
        assert!(matches!(
            stack.tcp_connect(remote).await,
            Err(NetStackError::Closed)
        ));
        assert!(matches!(
            stack.tcp_connect_oneshot(remote).await,
            Err(NetStackError::Closed)
        ));

        let payload = b"already admitted";
        udp.send_to(payload, remote)
            .await
            .expect("existing UDP remains open");
        let packet = raw.rx.recv().await.expect("stack must still drive traffic");
        assert_eq!(
            extract_v4_udp_payload(&packet).as_deref(),
            Some(&payload[..])
        );
    })
    .await
    .expect("parent cancellation did not fence admission without stopping the stack");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_scope_and_flowinfo_rejected_on_send() {
    timeout(LIMIT, async {
        let (a_pkts, _raw) = pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(dual_config("10.0.0.2/24", "fd00::2/64", 1280), a_pkts)
            .expect("spawn A");
        let s6 = a
            .udp_bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
            .expect("bind v6");
        assert!(matches!(
            s6.send_to(b"hi", SocketAddr::V6(SocketAddrV6::new(B_V6, 53, 1, 0)))
                .await,
            Err(NetStackError::InvalidAddress(_))
        ));
        assert!(matches!(
            s6.send_to(b"hi", SocketAddr::V6(SocketAddrV6::new(B_V6, 53, 0, 3)))
                .await,
            Err(NetStackError::InvalidAddress(_))
        ));
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_size_ring_wrap_v4_and_v6() {
    timeout(LIMIT, async {
        const MTU: u16 = 1280;
        let (a_pkts, b_pkts) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let a = NetStack::spawn(dual_config("10.0.0.2/24", "fd00::2/64", MTU), a_pkts)
            .expect("spawn A");
        let b = NetStack::spawn(dual_config("10.0.0.1/24", "fd00::1/64", MTU), b_pkts)
            .expect("spawn B");

        let mut rx_buf = vec![0u8; usize::from(MTU)];
        for (local, peer, max) in [
            (IpAddr::V4(A_V4), IpAddr::V4(B_V4), usize::from(MTU) - 28),
            (IpAddr::V6(A_V6), IpAddr::V6(B_V6), usize::from(MTU) - 48),
        ] {
            let sender = a.udp_bind(SocketAddr::new(local, 0)).expect("sender");
            let receiver = b.udp_bind(SocketAddr::new(peer, 7100)).expect("receiver");
            let marker = b.udp_bind(SocketAddr::new(peer, 7101)).expect("marker");
            let mut marker_buf = [0; 1];
            let sizes = [
                max - 7,
                max - 21,
                max - 11,
                max,
                max - 10,
                max,
                max,
                max - 1,
            ];
            let queued: Vec<_> = sizes
                .into_iter()
                .enumerate()
                .map(|(i, size)| pattern(100 + i as u64, size))
                .collect();
            for payload in &queued {
                sender
                    .send_to(payload, receiver.local_addr())
                    .await
                    .expect("enqueue");
            }
            sender
                .send_to(b"1", marker.local_addr())
                .await
                .expect("send marker");
            let (len, src) = marker
                .recv_from(&mut marker_buf)
                .await
                .expect("first marker");
            assert_eq!((len, src, marker_buf), (1, sender.local_addr(), *b"1"));

            // All eight packets reached the RX ring. Fifty bytes remain at its tail.
            // Free room at the head without emptying the ring; the next packet must wrap.
            for payload in &queued[..2] {
                let (n, src) = receiver.recv_from(&mut rx_buf).await.expect("drain two");
                assert_eq!(src, sender.local_addr());
                assert_eq!(&rx_buf[..n], payload.as_slice());
            }
            let wrapped = pattern(200, max - 3);
            sender
                .send_to(&wrapped, receiver.local_addr())
                .await
                .expect("enqueue wrap");
            sender
                .send_to(b"2", marker.local_addr())
                .await
                .expect("send marker");
            let (len, src) = marker
                .recv_from(&mut marker_buf)
                .await
                .expect("second marker");
            assert_eq!((len, src, marker_buf), (1, sender.local_addr(), *b"2"));

            for payload in queued[2..].iter().chain([&wrapped]) {
                let (n, src) = receiver
                    .recv_from(&mut rx_buf)
                    .await
                    .expect("receive after wrap");
                assert_eq!(src, sender.local_addr());
                assert_eq!(&rx_buf[..n], payload.as_slice());
            }
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_queue_waits_resumes_and_allows_concurrent_recv() {
    timeout(LIMIT, async {
        // Capacity 1 outbound channel held full so smoltcp's UDP TX ring fills up.
        let (a_pkts, mut raw) = pipe(1);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1280), a_pkts).expect("spawn A");
        let sock = Arc::new(a.udp_bind(SocketAddr::from((A_V4, 7200))).expect("bind"));
        let target = SocketAddr::from((B_V4, 9999));

        // Fill outbound channel (1 slot) + UDP TX ring (up to 8 slots) until next send pends.
        let payload = vec![0x5Au8; 1200];
        let mut sent_before_block = 0usize;
        for _ in 0..16 {
            match timeout(Duration::from_millis(40), sock.send_to(&payload, target)).await {
                Ok(Ok(_)) => sent_before_block += 1,
                Ok(Err(e)) => panic!("unexpected send error: {e}"),
                Err(_) => break,
            }
        }
        assert!(
            sent_before_block >= 1,
            "expected at least 1 queued datagram"
        );

        // Start a blocked send_to and a second serialized send_to.
        let s1 = Arc::clone(&sock);
        let p1 = vec![0x11u8; 1200];
        let send1 = tokio::spawn(async move { s1.send_to(&p1, target).await });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!send1.is_finished(), "send1 must wait on full TX ring");

        let s2 = Arc::clone(&sock);
        let p2 = vec![0x22u8; 1200];
        let send2 = tokio::spawn(async move { s2.send_to(&p2, target).await });

        // Simultaneous recv_from must NOT be blocked by send_gate / full TX ring!
        raw.tx
            .send(raw_udp_v4(B_V4, A_V4, 8888, 7200, b"inbound-while-tx-full"))
            .await
            .expect("inject inbound");
        let mut rbuf = [0u8; 64];
        let (n, src) = timeout(Duration::from_secs(1), sock.recv_from(&mut rbuf))
            .await
            .expect("recv_from blocked by pending send_to")
            .expect("recv_from ok");
        assert_eq!(&rbuf[..n], b"inbound-while-tx-full");
        assert_eq!(src, SocketAddr::from((B_V4, 8888)));

        // Drain outbound channel so both blocked senders complete.
        let mut drained = 0usize;
        let expected_total = sent_before_block + 2;
        while drained < expected_total {
            let _ = timeout(Duration::from_secs(2), raw.rx.recv())
                .await
                .expect("drain timed out")
                .expect("channel open");
            drained += 1;
        }
        assert_eq!(send1.await.expect("send1 join").expect("send1 ok"), 1200);
        assert_eq!(send2.await.expect("send2 join").expect("send2 ok"), 1200);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_pending_send_not_emitted_under_capacity_race() {
    timeout(LIMIT, async {
        let (a_pkts, mut raw) = pipe(1);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1280), a_pkts).expect("spawn A");
        let sock = Arc::new(a.udp_bind(SocketAddr::from((A_V4, 7201))).expect("bind"));
        let target = SocketAddr::from((B_V4, 9999));

        // Fill outbound channel + TX ring completely using max-sized payloads.
        let filler = vec![0x33u8; 1252];
        let mut committed_or_queued = 0usize;
        for _ in 0..16 {
            match timeout(Duration::from_millis(30), sock.send_to(&filler, target)).await {
                Ok(Ok(_)) => committed_or_queued += 1,
                Ok(Err(e)) => panic!("unexpected send error: {e}"),
                Err(_) => break,
            }
        }
        assert!(committed_or_queued >= 1);

        // Start a tagged send_to that is guaranteed pending while the ring is full, then race
        // its cancellation against draining capacity from raw.rx.
        let cancel_payload = b"CANCEL-ME-NEVER-EMIT".to_vec();
        let gate = Arc::new(Barrier::new(2));
        let s_cancel = Arc::clone(&sock);
        let gate_cancel = Arc::clone(&gate);
        let cancel_handle = tokio::spawn(async move {
            {
                let mut fut = std::pin::pin!(s_cancel.send_to(&cancel_payload, target));
                // Poll once while queue is full so it registers its TX waker and pends.
                let polled = timeout(Duration::from_millis(40), &mut fut).await;
                assert!(
                    polled.is_err(),
                    "tagged send unexpectedly succeeded immediately"
                );
                // Synchronize cancellation with the drainer returning channel capacity.
                gate_cancel.wait().await;
            }
        });

        // Wait until cancel task has registered its pending future, then release both together.
        gate.wait().await;
        let mut seen = Vec::new();
        for _ in 0..committed_or_queued {
            let pkt = timeout(Duration::from_secs(2), raw.rx.recv())
                .await
                .expect("drain timed out")
                .expect("channel open");
            if let Some(p) = extract_v4_udp_payload(&pkt) {
                seen.push(p);
            }
        }
        cancel_handle.await.expect("cancel task join");

        // Confirm no extra packet with the cancelled payload arrives.
        while let Ok(Some(pkt)) = timeout(Duration::from_millis(100), raw.rx.recv()).await {
            if let Some(p) = extract_v4_udp_payload(&pkt) {
                seen.push(p);
            }
        }
        assert!(
            seen.iter().all(|p| p != b"CANCEL-ME-NEVER-EMIT"),
            "cancelled pending send was emitted"
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_discards_stack_queued_distinguishes_channel_committed() {
    timeout(LIMIT, async {
        // Channel capacity = 1: first datagram commits to the channel; subsequent datagrams
        // remain queued inside smoltcp's TX ring while the channel stays full.
        let (a_pkts, mut raw) = pipe(1);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1280), a_pkts).expect("spawn A");
        let sock = a.udp_bind(SocketAddr::from((A_V4, 7202))).expect("bind");
        let target = SocketAddr::from((B_V4, 9999));

        // Datagram #0: wait until the stack task moves it into the 1-slot outbound channel.
        sock.send_to(b"COMMITTED-0", target)
            .await
            .expect("enqueue committed-0");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while raw.rx.is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "COMMITTED-0 never entered outbound channel"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Channel is now full (1/1). Enqueue STACK-QUEUED-1 into smoltcp's TX ring.
        sock.send_to(b"STACK-QUEUED-1", target)
            .await
            .expect("enqueue stack-queued-1");
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Shut down the stack BEFORE draining raw.rx.
        timeout(Duration::from_secs(1), a.shutdown())
            .await
            .expect("shutdown hung");

        // Drain everything in raw.rx: COMMITTED-0 was already channel-committed,
        // whereas STACK-QUEUED-1 was discarded from smoltcp before the final poll.
        let mut payloads = Vec::new();
        while let Some(pkt) = raw.rx.recv().await {
            if let Some(p) = extract_v4_udp_payload(&pkt) {
                payloads.push(p);
            }
        }
        assert_eq!(payloads, vec![b"COMMITTED-0".to_vec()]);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn inbound_only_closure_discards_buffered_input_and_queued_output() {
    timeout(LIMIT, async {
        let (packets, mut raw) = pipe(2);
        let stack = NetStack::spawn(v4_config("10.0.0.2/24", 1280), packets).expect("spawn");
        let sock = stack
            .udp_bind(SocketAddr::from((A_V4, 7205)))
            .expect("bind");
        sock.send_to(b"queued but not committed", SocketAddr::from((B_V4, 9999)))
            .await
            .expect("queue UDP");
        // A packet to an unbound port would trigger an ICMP reply if ingress were polled.
        raw.tx
            .try_send(raw_udp_v4(B_V4, A_V4, 8888, 9999, b"buffered input"))
            .expect("buffer inbound UDP");
        // There has been no opportunity for the current-thread stack task to run.
        drop(raw.tx);
        assert_eq!(raw.rx.recv().await, None, "shutdown emitted an old packet");
        assert!(matches!(
            sock.recv_from(&mut [0; 32]).await,
            Err(NetStackError::Closed)
        ));
    })
    .await
    .expect("inbound-only closure did not shut down the stack");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_send_and_recv_wake_on_shutdown() {
    timeout(LIMIT, async {
        let (a_pkts, _raw) = pipe(1);
        let a = NetStack::spawn(v4_config("10.0.0.2/24", 1280), a_pkts).expect("spawn A");
        let sock = Arc::new(a.udp_bind(SocketAddr::from((A_V4, 7203))).expect("bind"));
        let target = SocketAddr::from((B_V4, 9999));

        let filler = vec![0x77u8; 1252];
        for _ in 0..16 {
            if timeout(Duration::from_millis(30), sock.send_to(&filler, target))
                .await
                .is_err()
            {
                break;
            }
        }

        let s_send = Arc::clone(&sock);
        let send_task = tokio::spawn(async move { s_send.send_to(&filler, target).await });
        let s_recv = Arc::clone(&sock);
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            s_recv.recv_from(&mut buf).await
        });

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!send_task.is_finished());
        assert!(!recv_task.is_finished());

        timeout(Duration::from_secs(1), a.shutdown())
            .await
            .expect("shutdown hung");

        assert!(matches!(
            timeout(Duration::from_secs(1), send_task)
                .await
                .expect("send hung")
                .expect("send join"),
            Err(NetStackError::Closed)
        ));
        assert!(matches!(
            timeout(Duration::from_secs(1), recv_task)
                .await
                .expect("recv hung")
                .expect("recv join"),
            Err(NetStackError::Closed)
        ));
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn pending_send_and_recv_wake_on_outbound_only_closure() {
    timeout(LIMIT, async {
        for blocked in [false, true] {
            let (packets, raw) = pipe(1);
            // Hold one outbound permit to deterministically fill the socket's TX ring.
            // The idle pass instead leaves the outbound channel completely unblocked.
            let _permit = blocked.then(|| packets.tx.clone().try_reserve_owned().expect("permit"));
            let stack = NetStack::spawn(v4_config("10.0.0.2/24", 1280), packets).expect("spawn");
            let sock = stack
                .udp_bind(SocketAddr::from((A_V4, 7204)))
                .expect("bind");
            let target = SocketAddr::from((B_V4, 9999));
            let filler = [0x55; 1252];
            if blocked {
                for _ in 0..8 {
                    sock.send_to(&filler, target).await.expect("fill TX ring");
                }
            }
            // Run at least one ordinary poll before closing the outbound channel.
            raw.tx
                .send(raw_udp_v4(B_V4, A_V4, 8888, 7204, b"ready"))
                .await
                .expect("inject inbound");
            let mut buf = [0; 64];
            let (n, _) = sock.recv_from(&mut buf).await.expect("initial receive");
            assert_eq!(&buf[..n], b"ready");
            let mut recv = std::pin::pin!(sock.recv_from(&mut buf));
            assert_pending(recv.as_mut());

            let recv_result = if blocked {
                let mut send = std::pin::pin!(sock.send_to(&filler, target));
                assert_pending(send.as_mut());
                drop(raw.rx);
                let (send_result, recv_result) = tokio::join!(send, recv);
                assert!(matches!(send_result, Err(NetStackError::Closed)));
                recv_result
            } else {
                drop(raw.rx);
                recv.await
            };
            assert!(matches!(recv_result, Err(NetStackError::Closed)));
            assert!(matches!(
                sock.send_to(b"after-close", target).await,
                Err(NetStackError::Closed)
            ));
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn an_address_no_host_can_have_is_refused() {
    for address in [
        "224.0.0.1/24",
        "255.255.255.255/32",
        "0.0.0.0/0",
        "ff02::1/64",
        "::/0",
    ] {
        let (packets, _peer) = bridged_pipe(DEFAULT_PACKET_CAPACITY);
        let refused = NetStack::spawn(v4_config(address, 1400), packets).err();
        assert!(
            matches!(refused, Some(NetStackError::Config(_))),
            "{address}: {refused:?}"
        );
    }
}
