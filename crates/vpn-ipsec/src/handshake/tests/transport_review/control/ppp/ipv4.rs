//! Real TCP and UDP on two independent userspace stacks, in process only.
//! The in-memory LNS uses its responder ESP SA for every packet it exchanges.
use super::*;
use crate::handshake::transport::control::ppp::ipv4::{PointToPoint, Received};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, UdpPacket};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_core::{EnginePackets, TunnelConfig, packet_channel};
use vpn_netstack::{NetStack, NetStackConfig};

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);

fn established<'a>(review: &'a mut ReviewTransport, peer: &mut Transport) -> PointToPoint<'a> {
    let (mut setup, last) = pending_ack(review, peer, true);
    assert_eq!(open(peer, &last)[4], 2);
    setup.sent().unwrap();
    setup.into_ipv4(LOCAL, REMOTE).unwrap()
}

fn stack(address: Ipv4Addr, mtu: usize) -> (NetStack, EnginePackets) {
    let (packets, engine) = packet_channel(32);
    let config = TunnelConfig {
        addresses: vec![format!("{address}/32").parse().unwrap()],
        mtu: mtu.try_into().unwrap(),
        routes: vec![],
        dns: vec![],
    };
    (
        NetStack::spawn(NetStackConfig::from_tunnel(&config), packets).unwrap(),
        engine,
    )
}

fn from_remote(peer: &mut Transport, ip: &[u8]) -> Vec<u8> {
    let header = [0, 2, 0x12, 0x34, 0, 0x56, 255, 3, 0, 0x21];
    peer.seal(&[header.as_slice(), ip].concat()).unwrap()
}

#[tokio::test]
async fn two_userspace_stacks_exchange_udp_and_segmented_tcp_over_one_child() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let mut link = established(&mut review, &mut peer);
    assert_eq!(link.mtu(), 1024);
    let (client, mut outbound) = stack(LOCAL, link.mtu());
    let (server, mut inbound) = stack(REMOTE, link.mtu());
    let endpoint = SocketAddr::new(REMOTE.into(), 9000);
    let source = SocketAddr::new(LOCAL.into(), 9100);
    let listener = async {
        let udp = server.udp_bind(endpoint).unwrap();
        let mut tcp = server.tcp_listen(endpoint.port()).await.unwrap();
        let mut buf = [0; 4096];
        let (n, remote) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(remote, source);
        assert_eq!(n, 996);
        udp.send_to(&buf[..n], remote).await.unwrap();
        let (mut stream, _) = tcp.accept().await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 42);
    };
    let app = async {
        let udp = client.udp_bind(source).unwrap();
        let bytes = [0x65; 996];
        udp.send_to(&bytes, endpoint).await.unwrap();
        let mut received = [0; 996];
        assert_eq!(udp.recv_from(&mut received).await.unwrap(), (996, endpoint));
        assert_eq!(received, bytes);
        let mut stream = client.tcp_connect(endpoint).await.unwrap();
        let payload: [u8; 4096] = std::array::from_fn(|i| (i % 239) as u8);
        stream.write_all(&payload).await.unwrap();
        let mut echo = [0; 4096];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, payload);
        stream.write_u8(42).await.unwrap();
    };
    let relay = async {
        loop {
            tokio::select! {
                Some(ip) = outbound.from_netstack.recv() => {
                    let sealed = link.send(&ip).unwrap().unwrap();
                    let ppp = open(&mut peer, &sealed);
                    assert_eq!(&ppp[..4], &[255, 3, 0, 0x21]);
                    assert_eq!(&ppp[4..], ip.as_ref());
                    inbound.to_netstack.send(ppp[4..].to_vec().into()).await.unwrap();
                },
                Some(ip) = inbound.from_netstack.recv() => {
                    let sealed = from_remote(&mut peer, &ip);
                    let Received::Packet(opened) = link.receive(&sealed).unwrap() else {
                        panic!("expected delivered point-to-point packet");
                    };
                    assert_eq!(opened.as_slice(), ip.as_ref());
                    outbound.to_netstack.send(opened.to_vec().into()).await.unwrap();
                },
                else => panic!("unexpected end of packet stream")
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::select! {
            _ = async { tokio::join!(listener, app); } => {},
            _ = relay => unreachable!(),
        }
    })
    .await
    .unwrap();
    let stop = link.stop().unwrap();
    assert_eq!(&peer.open(&stop).unwrap().unwrap()[18..20], &[0, 4]);
    assert!(matches!(link.send(&[]), Err(VpnError::SessionClosed)));
    let close = peer.seal(&ack(2, 5)).unwrap();
    assert!(matches!(link.receive(&close), Ok(Received::Dropped)));
    assert!(matches!(link.tick(), Err(VpnError::SessionClosed)));
    client.shutdown().await;
    server.shutdown().await;
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[test]
fn no_ipv4_before_iccn_and_final_ipcp_ack_or_for_unapproved_endpoints() {
    for (iccn, submit, local, remote) in [
        (false, true, LOCAL, REMOTE),
        (true, false, LOCAL, REMOTE),
        (true, true, OTHER, REMOTE),
        (true, true, LOCAL, OTHER),
    ] {
        let (mut review, mut gateway, mut peer) = confirmed();
        let (mut setup, last) = pending_ack(&mut review, &mut peer, iccn);
        if submit {
            assert_eq!(open(&mut peer, &last)[4], 2);
            setup.sent().unwrap();
        }
        assert!(setup.into_ipv4(local, remote).is_err());
        assert!(review.start_call(IDS, 1, 1500).is_err());
        cleanup(review, &mut gateway);
        assert_eq!(gateway.deletes, 1);
    }
    let (mut review, _, mut peer) = confirmed();
    let setup = start(&mut review, &mut peer, peer::identities(true).0);
    assert!(setup.into_ipv4(LOCAL, REMOTE).is_err());
}

fn datagram(source: Ipv4Addr, dest: Ipv4Addr, len: usize) -> Vec<u8> {
    let mut ip = Ipv4Packet::new_unchecked(vec![0; len]);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(len as u16);
    ip.set_src_addr(source);
    ip.set_dst_addr(dest);
    ip.set_next_header(IpProtocol::Udp);
    ip.set_hop_limit(64);
    ip.fill_checksum();
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp.set_src_port(9010);
    udp.set_dst_port(9000);
    udp.set_len((len - 20) as u16);
    udp.fill_checksum(&IpAddress::Ipv4(source), &IpAddress::Ipv4(dest));
    ip.into_inner()
}

fn disallowed(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<Vec<u8>> {
    let good = datagram(src, dst, 32);
    let mut corrupt = good.clone();
    corrupt[30] ^= 1;
    let mut fragment = Ipv4Packet::new_unchecked(good.clone());
    fragment.set_more_frags(true);
    fragment.fill_checksum();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut bad_header = good;
    bad_header[10] ^= 1;
    vec![
        datagram(src, OTHER, 32),
        datagram(OTHER, dst, 32),
        datagram(src, dst, 1025),
        corrupt,
        fragment.into_inner(),
        trailing,
        bad_header,
    ]
}

#[test]
fn enforce_inner_hosts_mru_checksums_replay_and_peer_stop() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let mut link = established(&mut review, &mut peer);
    for bad in disallowed(LOCAL, REMOTE) {
        assert!(link.send(&bad).unwrap().is_none());
    }
    for bad in disallowed(REMOTE, LOCAL) {
        let esp = from_remote(&mut peer, &bad);
        assert!(matches!(link.receive(&esp), Ok(Received::Dropped)));
    }
    let good = datagram(REMOTE, LOCAL, 1024);
    let esp = from_remote(&mut peer, &good);
    assert!(matches!(link.receive(&good), Ok(Received::Dropped)));
    assert!(matches!(link.receive(&esp), Ok(Received::Packet(ip)) if *ip == good));
    assert!(matches!(link.receive(&esp), Ok(Received::Dropped)));
    let stop = [
        0xc8, 2, 0, 36, 0x12, 0x34, 0, 0, 0, 2, 0, 4, 0x80, 8, 0, 0, 0, 0, 0, 4, 0x80, 8, 0, 0, 0,
        9, 0, 5, 0x80, 8, 0, 0, 0, 1, 0, 1,
    ];
    for _ in 0..2 {
        let sealed = peer.seal(&stop).unwrap();
        let Received::Reply(reply) = link.receive(&sealed).unwrap() else {
            panic!("expected sealed StopCCN ACK");
        };
        assert_eq!(
            peer.open(&reply).unwrap().unwrap(),
            [0xc8, 2, 0, 12, 0, 5, 0, 0, 0, 4, 0, 3]
        );
        assert!(matches!(
            link.send(&datagram(LOCAL, REMOTE, 32)),
            Err(VpnError::SessionClosed)
        ));
    }
    link.cancel();
    assert!(matches!(link.receive(&esp), Err(VpnError::SessionClosed)));
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[tokio::test(start_paused = true)]
async fn deadline_and_packet_bounds_survive_the_data_handoff() {
    for expire in [true, false] {
        let (mut review, mut gateway, mut peer) = confirmed();
        let good = datagram(LOCAL, REMOTE, 32);
        if expire {
            advance(Duration::from_secs(29)).await;
        }
        let mut link = established(&mut review, &mut peer);
        if expire {
            advance(Duration::from_secs(1)).await;
            assert!(matches!(link.send(&good), Err(VpnError::Timeout { .. })));
        } else {
            for _ in 0..1024 {
                assert!(link.send(&good).unwrap().is_some());
            }
            assert!(matches!(link.send(&good), Err(VpnError::TunnelLost(_))));
        }
        assert!(matches!(link.tick(), Err(VpnError::SessionClosed)));
        cleanup(review, &mut gateway);
        assert_eq!(gateway.deletes, 1);
    }
}

#[cfg(feature = "l2tp-rekey")]
mod renewal;

fn lcp(peer: &mut Transport, body: &[u8]) -> Vec<u8> {
    let header = [0, 2, 0x12, 0x34, 0, 0x56, 255, 3, 0xc0, 0x21];
    peer.seal(&[header.as_slice(), body].concat()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn protected_echo_survives_ipcp_and_does_not_reset_the_parent_deadline() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let mut link = established(&mut review, &mut peer);
    for bad in [
        &[9, 73, 0, 7, 0, 0, 0][..],
        &[9, 73, 0, 8, 0, 0, 0, 0, 1],
        &[9, 73, 0, 8, 1, 2, 3, 4],
    ] {
        let wire = lcp(&mut peer, bad);
        assert!(matches!(link.receive(&wire), Ok(Received::Dropped)));
    }
    let wire = lcp(&mut peer, &[9, 73, 0, 9, 0, 0, 0, 0, 42]);
    let Received::Reply(answer) = link.receive(&wire).unwrap() else {
        panic!("missing protected LCP reply");
    };
    assert_eq!(
        open(&mut peer, &answer),
        [255, 3, 0xc0, 0x21, 10, 73, 0, 9, 0, 0, 0, 0, 42]
    );
    assert!(matches!(link.receive(&wire), Ok(Received::Dropped)));

    // A legitimate request may be larger than the peer can receive.
    let mut body = vec![9, 1, 4, 1, 0, 0, 0, 0];
    body.resize(1025, 1);
    let wire = lcp(&mut peer, &body);
    let Received::Reply(answer) = link.receive(&wire).unwrap() else {
        panic!("missing MRU-limited LCP reply");
    };
    let ppp = open(&mut peer, &answer);
    assert_eq!(ppp.len(), 1024 + 4);
    assert_eq!(&ppp[4..8], &[10, 1, 4, 0]);
    for id in 1..=5 {
        advance(Duration::from_secs(5)).await;
        let request = link.tick().unwrap().unwrap();
        assert_eq!(
            open(&mut peer, &request),
            [255, 3, 0xc0, 0x21, 9, id, 0, 8, 0, 0, 0, 0]
        );
        let answer = lcp(&mut peer, &[10, id, 0, 8, 0, 0, 0, 0]);
        assert!(matches!(link.receive(&answer), Ok(Received::Dropped)));
        assert!(link.tick().unwrap().is_none());
    }
    assert!(link.send(&datagram(LOCAL, REMOTE, 32)).unwrap().is_some());
    advance(Duration::from_secs(5)).await;
    assert!(matches!(link.tick(), Err(VpnError::Timeout { .. })));
    assert!(link.closed());
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[tokio::test(start_paused = true)]
async fn silent_peer_stale_replies_and_busy_outbound_cannot_keep_the_child_alive() {
    let (mut review, mut gateway, mut peer) = confirmed();
    let mut link = established(&mut review, &mut peer);
    for id in 1..=3 {
        // A late timer must not cause a burst.
        advance(Duration::from_secs(if id == 1 { 8 } else { 5 })).await;
        let request = link.tick().unwrap().unwrap();
        assert_eq!(open(&mut peer, &request)[5], id);
        assert!(link.tick().unwrap().is_none());
        let wrong_id = lcp(&mut peer, &[10, id - 1, 0, 8, 0, 0, 0, 0]);
        let wrong_magic = lcp(&mut peer, &[10, id, 0, 8, 0, 0, 0, 1]);
        for wire in [wrong_id, wrong_magic] {
            assert!(matches!(link.receive(&wire), Ok(Received::Dropped)));
        }
        let invalid = from_remote(&mut peer, &datagram(OTHER, LOCAL, 32));
        assert!(matches!(link.receive(&invalid), Ok(Received::Dropped)));
        assert!(link.send(&datagram(LOCAL, REMOTE, 32)).unwrap().is_some());
    }
    advance(Duration::from_secs(5)).await;
    assert!(matches!(link.tick(), Err(VpnError::TunnelLost(_))));
    assert!(matches!(
        link.send(&datagram(LOCAL, REMOTE, 32)),
        Err(VpnError::SessionClosed)
    ));
    cleanup(review, &mut gateway);
    assert_eq!(gateway.deletes, 1);
}

#[test]
fn post_ipcp_echo_budget_and_renegotiation_stay_fail_closed() {
    for renegotiate in [false, true] {
        let (mut review, mut gateway, mut peer) = confirmed();
        let mut link = established(&mut review, &mut peer);
        if renegotiate {
            let request = lcp(&mut peer, &[1, 77, 0, 4]);
            assert!(matches!(
                link.receive(&request),
                Err(VpnError::Unsupported(_))
            ));
        } else {
            for id in 0..64 {
                let request = lcp(&mut peer, &[9, id, 0, 8, 0, 0, 0, 0]);
                assert!(matches!(link.receive(&request), Ok(Received::Reply(_))));
            }
            let request = lcp(&mut peer, &[9, 64, 0, 8, 0, 0, 0, 0]);
            assert!(matches!(
                link.receive(&request),
                Err(VpnError::TunnelLost(_))
            ));
        }
        assert!(link.closed());
        cleanup(review, &mut gateway);
        assert_eq!(gateway.deletes, 1);
    }
}
