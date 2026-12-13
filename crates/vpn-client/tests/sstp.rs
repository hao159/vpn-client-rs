//! Public API via a local-only TCP listener and a second in-process IP stack.
#![cfg(feature = "sstp")]

#[path = "../../vpn-sstp/tests/common/mod.rs"]
mod peer;
use peer::{Fixture, establish, fixture, frame, read, send};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, split},
    net::TcpListener,
    time::timeout,
};
use vpn_client::{ConnectConfig, ProtocolKind, SstpConfig, TunnelConfig, VpnClient};
use vpn_core::packet_channel;
use vpn_netstack::{NetStack, NetStackConfig};

#[tokio::test]
async fn public_sstp_session_moves_udp_and_tcp_while_reading_split_control() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let Fixture {
        gateway,
        auth,
        mut inner,
        tls,
        digest,
    } = fixture(true);
    let cfg = ConnectConfig::Sstp(
        SstpConfig::new(
            endpoint,
            gateway,
            auth,
            vec!["10.0.1.0/24".parse().unwrap()],
        )
        .unwrap(),
    );
    assert_eq!(format!("{cfg:?}"), "ConnectConfig::Sstp(<redacted>)");
    assert!(!cfg.supports_rebinding());
    assert!(!cfg.needs_prompter());
    let target: SocketAddr = "10.0.1.9:9000".parse().unwrap();
    let peer = async {
        let (socket, addr) = listener.accept().await.unwrap();
        assert!(addr.ip().is_loopback());
        socket.set_nodelay(true).unwrap();
        let mut io = tls.accept(socket).await.unwrap();
        let (packets, mut engine) = packet_channel(64);
        let config = TunnelConfig {
            addresses: vec!["10.0.1.9/24".parse().unwrap()],
            mtu: 1400,
            routes: vec![],
            dns: vec![],
        };
        let stack = NetStack::spawn(NetStackConfig::from_tunnel(&config), packets).unwrap();
        let udp = stack.udp_bind(target).unwrap();
        let mut tcp = stack.tcp_listen(target.port()).await.unwrap();
        establish(&mut io, &mut inner, digest, endpoint.port()).await;
        // A partial inbound control frame must survive an outbound datagram.
        io.write_all(&[16, 1]).await.unwrap();
        io.flush().await.unwrap();
        let first = read(&mut io, 0x21).await;
        assert_eq!(&first[16..20], &[10, 0, 1, 9]);
        io.write_all(&[0, 8, 0, 8, 0, 0]).await.unwrap();
        io.flush().await.unwrap();
        assert_eq!(frame(&mut io).await, [16, 1, 0, 8, 0, 9, 0, 0]);
        engine.to_netstack.send(first.into()).await.unwrap();
        let (mut r, mut w) = split(io);
        let receive = async {
            loop {
                let wire = frame(&mut r).await;
                if wire[1] == 1 {
                    assert_eq!(&wire[4..6], &[0, 6]);
                    break;
                }
                assert_eq!(&wire[4..8], &[255, 3, 0, 33]);
                engine
                    .to_netstack
                    .send(wire[8..].to_vec().into())
                    .await
                    .unwrap();
            }
        };
        let transmit = async {
            while let Some(p) = engine.from_netstack.recv().await {
                send(&mut w, 0x21, &p).await;
            }
        };
        let services = async {
            let mut buf = [0; 32];
            let (n, remote) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"udp");
            udp.send_to(b"reply", remote).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            stream.read_exact(&mut buf[..3]).await.unwrap();
            assert_eq!(&buf[..3], b"tcp");
            stream.write_all(b"done").await.unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! { _=receive=>(), _=transmit=>panic!("early close"), _=services=>unreachable!() }
        stack.shutdown().await;
    };
    let user = async {
        let client = VpnClient::new();
        let session = client.connect(cfg, Default::default()).await.unwrap();
        assert_eq!(session.capabilities().protocol, ProtocolKind::Sstp);
        let info = session.tunnel_config();
        assert_eq!(info.addresses[0].to_string(), "10.0.1.2/32");
        assert_eq!(info.dns, [IpAddr::from([10, 0, 1, 9])]);
        assert_eq!(info.mtu, 1400);
        let udp = session.udp_bind("10.0.1.2:9010".parse().unwrap()).unwrap();
        // UDP enqueue succeeds; the out-of-policy datagram must not hit the peer.
        udp.send_to(b"no", "192.0.2.1:9999".parse().unwrap())
            .await
            .unwrap();
        udp.send_to(b"udp", target).await.unwrap();
        let mut buf = [0; 32];
        assert_eq!(udp.recv_from(&mut buf).await.unwrap(), (5, target));
        assert_eq!(&buf[..5], b"reply");
        let mut tcp = session.tcp_connect(target).await.unwrap();
        tcp.write_all(b"tcp").await.unwrap();
        tcp.read_exact(&mut buf[..4]).await.unwrap();
        assert_eq!(&buf[..4], b"done");
        drop(tcp);
        drop(udp);
        session.disconnect().await.unwrap();
        assert!(client.sessions().is_empty());
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(peer, user);
    })
    .await
    .unwrap();
}
