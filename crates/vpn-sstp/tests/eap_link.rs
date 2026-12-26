//! Serial link over a Tokio memory pipe. No host networking.
mod common;
use common::*;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};
use vpn_sstp::{SstpConfig, connect};

#[tokio::test]
async fn authenticated_client_and_server_agree_on_binding_ipcp_echo_and_teardown() {
    let (client, server) = duplex(8192);
    let Fixture {
        gateway,
        auth,
        tls,
        mut inner,
        digest,
        ..
    } = fixture(true);
    // Empty UDP datagram, addresses swapped to form the server's reply.
    let mut packet = [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 1, 2, 10, 0, 1, 1, 0, 7, 0, 7, 0, 8, 0, 0,
    ];
    let sum = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_be_bytes(*b) as u32)
        .sum::<u32>();
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let mut response = packet;
    response.swap(15, 19);
    let peer = async {
        let mut io = tls.accept(server).await.unwrap();
        establish(&mut io, &mut inner, digest, 443).await;
        assert_eq!(read(&mut io, 0x21).await, packet);
        io.write_all(&[16, 1, 0, 8, 0, 8, 0, 0]).await.unwrap();
        io.flush().await.unwrap();
        assert_eq!(frame(&mut io).await, [16, 1, 0, 8, 0, 9, 0, 0]);
        // A parallel NCP is rejected without terminating IPCP, even when
        // the peer's MRU requires truncating the original PPP information.
        for (id, ncp) in [(1, 0x8057u16), (2, 0x8281)] {
            let mut request = vec![1, id, 0x05, 0xdc];
            request.resize(1500, 0);
            send(&mut io, ncp, &request).await;
            let reject = read(&mut io, 0xc021).await;
            assert_eq!(reject.len(), 1400);
            assert_eq!(reject[..4], [8, id, 5, 120]);
            assert_eq!(reject[4..6], ncp.to_be_bytes());
            assert_eq!(&reject[6..], &request[..1394]);
        }
        send(&mut io, 0x21, &response).await;
        assert_eq!(&frame(&mut io).await[4..6], &[0, 6]);
        io.write_all(&[16, 1, 0, 8, 0, 7, 0, 0]).await.unwrap();
        io.flush().await.unwrap();
    };
    let user = async {
        let mut link = connect(client, gateway, auth).await.unwrap();
        assert_eq!(link.address(), Ipv4Addr::new(10, 0, 1, 2));
        assert_eq!(link.dns(), &[Ipv4Addr::new(10, 0, 1, 9)]);
        assert_eq!(link.mtu(), 1400);
        assert!(link.send_ipv4(&response).await.is_err());
        link.send_ipv4(&packet).await.unwrap();
        assert_eq!(&**link.recv_ipv4().await.unwrap(), &response);
        link.disconnect().await.unwrap();
    };
    timeout(Duration::from_secs(8), async {
        tokio::join!(peer, user);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn neither_unprotected_success_nor_server_only_tls_can_open_ipcp() {
    for mutual in [true, false] {
        let (client, server) = duplex(8192);
        let Fixture {
            gateway,
            auth,
            tls,
            mut inner,
            ..
        } = fixture(mutual);
        let peer = async {
            let mut io = tls.accept(server).await.unwrap();
            preface(&mut io, 443).await;
            if mutual {
                let hello = read(&mut io, EAP).await;
                send(&mut io, EAP, &[3, hello[1], 0, 4]).await;
            } else {
                run_eap(&mut io, &mut inner).await;
            }
            assert!(io.read_u8().await.is_err());
        };
        timeout(Duration::from_secs(8), async {
            let (_, result) = tokio::join!(peer, connect(client, gateway, auth));
            assert!(result.is_err());
        })
        .await
        .unwrap();
    }
}

/// The lists of one server's CA do not stand in for those of the other's.
#[tokio::test]
async fn a_revoked_https_or_eap_server_is_refused() {
    for (https, eap) in [(false, false), (true, false), (false, true)] {
        let (client, server) = duplex(8192);
        let Fixture {
            gateway,
            mut auth,
            tls,
            mut inner,
            digest,
            issuers,
            servers,
        } = fixture(true);
        let list = |n: usize, revoked: bool| {
            let server: &[u8] = &servers[n];
            let listed = if revoked { &[server][..] } else { &[] };
            [vpn_trust::testing::crl(&issuers[n], listed, 5).into()]
        };
        let gateway = gateway.with_crls(list(0, https)).unwrap();
        auth.server = auth.server.with_crls(list(1, eap)).unwrap();
        let peer = async {
            if let Ok(mut io) = tls.accept(server).await {
                assert!(!https, "the HTTPS handshake completed");
                establish(&mut io, &mut inner, digest, 443).await;
                // Keep the link open until the client's side of the test is over.
                std::future::pending::<()>().await;
            }
            std::future::pending::<()>().await;
        };
        // The fixture gives up loudly when a refused client hangs up, so look at the
        // client first.
        let result = timeout(Duration::from_secs(8), async {
            tokio::select! {
                biased;
                result = connect(client, gateway, auth) => result,
                () = peer => unreachable!(),
            }
        })
        .await
        .unwrap();
        match result {
            Ok(_) => assert!(!https && !eap),
            Err(e) => assert!((https || eap) && e.to_string().contains("Revoked"), "{e}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn silent_transport_cannot_hold_a_session_forever() {
    let (client, _server) = duplex(8192);
    let Fixture { gateway, auth, .. } = fixture(true);
    assert_eq!(
        connect(client, gateway, auth).await.err().unwrap().kind(),
        std::io::ErrorKind::TimedOut
    );
}

#[test]
fn engine_needs_explicit_split_routes_before_any_socket_is_opened() {
    let endpoint = "127.0.0.1:4443".parse().unwrap();
    for routes in [
        vec![],
        vec!["0.0.0.0/0"],
        vec!["0.0.0.0/1", "128.0.0.0/1"],
        vec!["10.0.1.7/24"],
        vec!["10.0.1.0/24"; 65],
    ] {
        let Fixture { gateway, auth, .. } = fixture(true);
        let nets = routes.into_iter().map(|s| s.parse().unwrap()).collect();
        assert!(SstpConfig::new(endpoint, gateway, auth, nets).is_err());
    }
}

#[tokio::test]
async fn identical_final_request_is_replayed_but_success_must_still_match() {
    for matching in [true, false] {
        let (client, server) = duplex(8192);
        let Fixture {
            gateway,
            auth,
            tls,
            mut inner,
            digest,
            ..
        } = fixture(true);
        let peer = async {
            let mut io = tls.accept(server).await.unwrap();
            preface(&mut io, 443).await;
            let id = common::eap(&mut io, &mut inner, true).await;
            assert_eq!(read(&mut io, EAP).await, [2, id, 0, 6, 13, 0]);
            let success_id = if matching { id } else { id.wrapping_add(1) };
            send(&mut io, EAP, &[3, success_id, 0, 4]).await;
            if matching {
                common::verify_binding(&mut io, &inner, digest).await;
                common::negotiate_ipcp(&mut io).await;
            } else {
                assert!(io.read_u8().await.is_err());
            }
        };
        timeout(Duration::from_secs(8), async {
            let (_, result) = tokio::join!(peer, connect(client, gateway, auth));
            assert_eq!(result.is_ok(), matching);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn same_identifier_does_not_replay_a_response_to_a_different_request() {
    let (client, server) = duplex(8192);
    let Fixture {
        gateway, auth, tls, ..
    } = fixture(true);
    let peer = async {
        let mut io = tls.accept(server).await.unwrap();
        preface(&mut io, 443).await;
        let hello = read(&mut io, EAP).await;
        assert_eq!(hello[1], 2);
        send(&mut io, EAP, &[1, 2, 0, 5, 1]).await;
        assert!(io.read_u8().await.is_err());
    };
    timeout(Duration::from_secs(8), async {
        let (_, result) = tokio::join!(peer, connect(client, gateway, auth));
        assert!(result.is_err());
    })
    .await
    .unwrap();
}

/// MikroTik RouterOS 7 asks to authenticate the client with MS-CHAPv2 and has no EAP for
/// PPP. The client must Nak the Authentication-Protocol with EAP (RFC 1661 §6.2), never
/// Reject it, acknowledge the peer's Terminate-Request, and fail as `Unsupported`.
#[tokio::test]
async fn mschap_only_peer_is_naked_with_eap_and_refused_clearly() {
    let (client, server) = duplex(8192);
    let Fixture {
        gateway, auth, tls, ..
    } = fixture(true);
    let peer = async {
        let mut io = tls.accept(server).await.unwrap();
        open_call(&mut io, 443).await;
        assert_eq!(read(&mut io, LCP).await, [1, 1, 0, 4]);
        send(&mut io, LCP, &[2, 1, 0, 4]).await;
        // MRU 1500, MS-CHAPv2, magic number: RouterOS's Configure-Request.
        let mschap = [
            1, 7, 0, 19, 1, 4, 5, 220, 3, 5, 0xc2, 0x23, 0x81, 5, 6, 1, 2, 3, 4,
        ];
        send(&mut io, LCP, &mschap).await;
        assert_eq!(read(&mut io, LCP).await, [3, 7, 0, 8, 3, 4, 0xc2, 0x27]);
        send(&mut io, LCP, &[5, 8, 0, 4]).await;
        assert_eq!(read(&mut io, LCP).await, [6, 8, 0, 4]);
    };
    timeout(Duration::from_secs(8), async {
        let (_, result) = tokio::join!(peer, connect(client, gateway, auth));
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::Unsupported
        );
    })
    .await
    .unwrap();
}

/// A peer that keeps asking for MS-CHAPv2 after the Nak is refused the same way.
#[tokio::test]
async fn peer_repeating_a_non_eap_protocol_is_refused_as_unsupported() {
    let (client, server) = duplex(8192);
    let Fixture {
        gateway, auth, tls, ..
    } = fixture(true);
    let peer = async {
        let mut io = tls.accept(server).await.unwrap();
        open_call(&mut io, 443).await;
        assert_eq!(read(&mut io, LCP).await, [1, 1, 0, 4]);
        send(&mut io, LCP, &[2, 1, 0, 4]).await;
        // The client reads 16 LCP packets: the Ack of its request and 15 of these.
        for id in 0..15u8 {
            send(&mut io, LCP, &[1, id, 0, 9, 3, 5, 0xc2, 0x23, 0x81]).await;
            assert_eq!(read(&mut io, LCP).await, [3, id, 0, 8, 3, 4, 0xc2, 0x27]);
        }
    };
    timeout(Duration::from_secs(8), async {
        let (_, result) = tokio::join!(peer, connect(client, gateway, auth));
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::Unsupported
        );
    })
    .await
    .unwrap();
}
