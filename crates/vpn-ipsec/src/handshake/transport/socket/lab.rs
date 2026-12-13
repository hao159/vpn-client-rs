//! Extra, separately labelled stock IPsec + scripted LNS test. Use the
//! authenticated transport negotiated by charon, not a synthetic ESP pair.
use super::*;
use crate::esp::l2tp::{ICRP, IDS, SCCRP, ack};
use crate::esp::transport::Transport;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_core::{EnginePackets, TunnelConfig, packet_channel};
use vpn_l2tp::{EapTls, EspTransport, Gateway};
use vpn_netstack::{NetStack, NetStackConfig};

use crate::handshake::ppp_peer as peer;

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const ENDPOINT: SocketAddr = SocketAddr::new(IpAddr::V4(REMOTE), 9000);
const SOURCE: SocketAddr = SocketAddr::new(IpAddr::V4(LOCAL), 9100);
const SERVER_HEADER: &[u8] = &[0, 2, 0, 5, 0, 7];
const CLIENT_HEADER: &[u8] = &[0, 2, 0x12, 0x34, 0, 0x56];

fn stack(addr: Ipv4Addr) -> (NetStack, EnginePackets) {
    let (packets, engine) = packet_channel(32);
    let config = TunnelConfig {
        addresses: vec![format!("{addr}/32").parse().unwrap()],
        mtu: 1024,
        routes: vec![],
        dns: vec![],
    };
    (
        NetStack::spawn(NetStackConfig::from_tunnel(&config), packets).unwrap(),
        engine,
    )
}

// Public userspace UDP and TCP sockets. The responder does not know the
// two expected payloads, only their lengths.
async fn exercise(stack: &NetStack) {
    let udp = stack.udp_bind(SOURCE).unwrap();
    let bytes = random::<996>(&SystemRandom::new()).unwrap();
    udp.send_to(&bytes, ENDPOINT).await.unwrap();
    let mut received = [0; 1024];
    assert_eq!(udp.recv_from(&mut received).await.unwrap(), (996, ENDPOINT));
    assert_eq!(received[..996], bytes);
    let mut tcp = stack.tcp_connect(ENDPOINT).await.unwrap();
    let payload = random::<4096>(&SystemRandom::new()).unwrap();
    tcp.write_all(&payload).await.unwrap();
    let mut echo = [0; 4096];
    tcp.read_exact(&mut echo).await.unwrap();
    assert_eq!(echo, payload);
    eprintln!("l2tp: UDP and TCP echoed");
}

async fn respond(stack: &NetStack) {
    let udp = stack.udp_bind(ENDPOINT).unwrap();
    let mut tcp = stack.tcp_listen(ENDPOINT.port()).await.unwrap();
    let mut buf = [0; 4096];
    let (n, remote) = udp.recv_from(&mut buf).await.unwrap();
    assert_eq!((n, remote), (996, SOURCE));
    udp.send_to(&buf[..n], remote).await.unwrap();
    let (mut stream, address) = tcp.accept().await.unwrap();
    assert_eq!(address.ip(), LOCAL);
    stream.read_exact(&mut buf).await.unwrap();
    stream.write_all(&buf).await.unwrap();
    // Keep the listener, connection and last write alive until StopCCN.
    std::future::pending::<()>().await;
}

// Scripted control, PPP and IP networking on the gateway side of XFRM.
// Only the test peer uses this ordinary UDP socket. The Rust client never
// binds or transmits on UDP/1701, and the guest forbids unprotected L2TP.
struct Lns(std::net::UdpSocket, Protection);

// Selected once by the test; no runtime downgrade or error fallback.
// The local test has no kernel XFRM, so the responder must seal every
// outgoing datagram and authenticate every incoming one on its own SA.
enum Protection {
    GuestXfrm,
    Loopback(Box<Transport>),
}

impl Protection {
    fn open(&mut self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Loopback(peer) => peer.open(bytes).unwrap().unwrap(),
            Self::GuestXfrm => bytes.to_vec(),
        }
    }

    fn seal(&mut self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Loopback(peer) => peer.seal(bytes).unwrap(),
            Self::GuestXfrm => bytes.to_vec(),
        }
    }
}

impl Lns {
    fn read(&mut self) -> Vec<u8> {
        let mut buf = [0; 2048];
        let n = self.0.recv(&mut buf).unwrap();
        self.1.open(&buf[..n])
    }

    fn write(&mut self, bytes: &[u8]) {
        let data = self.1.seal(bytes);
        assert_eq!(self.0.send(&data).unwrap(), data.len());
    }

    fn ppp(&mut self, msg: &[u8]) {
        self.write(&[CLIENT_HEADER, msg].concat());
    }

    fn reply(&mut self) -> Vec<u8> {
        let data = self.read();
        data.strip_prefix(SERVER_HEADER).unwrap().to_vec()
    }

    fn setup(&mut self, tls: &mut rustls::ServerConnection) {
        for (sent, reply) in [
            (1, SCCRP),
            (3, &ack(1, 2)[..]),
            (10, ICRP),
            (12, &ack(2, 4)[..]),
        ] {
            let control = self.read();
            assert_eq!(&control[18..20], &[0, sent]);
            self.write(reply);
        }
        assert_eq!(self.reply(), [255, 3, 0xc0, 0x21, 1, 1, 0, 4]);
        self.ppp(&[0xc0, 0x21, 1, 8, 0, 12, 1, 4, 4, 0, 3, 4, 0xc2, 0x27]);
        assert_eq!(&mut self.reply()[..5], &[255, 3, 0xc0, 0x21, 2]);
        self.ppp(&[0xc0, 0x21, 2, 1, 0, 4]);
        self.ppp(&[0xc2, 0x27, 1, 1, 0, 5, 1]);
        assert_eq!(&mut self.reply()[9..], b"anonymous");
        let id = peer::handshake(tls, |eap| {
            self.ppp(&[&[0xc2, 0x27][..], eap].concat());
            let p = self.reply();
            assert_eq!(&p[..6], &[255, 3, 0xc2, 0x27, 2, eap[1]]);
            Ok::<_, std::convert::Infallible>(p[4..].to_vec())
        })
        .unwrap();
        self.ppp(&[0xc2, 0x27, 3, id, 0, 4]);
        assert_eq!(self.reply(), vpn_l2tp::Ipcp::start(1).1);
        self.ppp(&[0x80, 0x21, 3, 1, 0, 10, 3, 6, 198, 51, 100, 2]);
        let mut assign = self.reply();
        assert_eq!(assign[4], 1);
        assert_eq!(&assign[10..], &LOCAL.octets());
        assign[4] = 2;
        self.ppp(&assign);
        self.ppp(&[0x80, 0x21, 1, 9, 0, 10, 3, 6, 198, 51, 100, 1]);
        assert_eq!(
            self.reply(),
            [255, 3, 0x80, 0x21, 2, 9, 0, 10, 3, 6, 198, 51, 100, 1]
        );
    }
}

#[tokio::test]
#[ignore = "scripted LNS inside isolated guest, not a stock PPP server"]
async fn scripted_lns() {
    require_guest();
    let socket = std::net::UdpSocket::bind("192.0.2.5:1701").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(35)))
        .unwrap();
    let (auth, mut tls) = peer::identities(true);
    std::fs::write("/run/lns/ca.der", &auth.server.ca).unwrap();
    std::fs::write("/run/lns/client.der", &auth.chain[0]).unwrap();
    std::fs::write("/run/lns/key.der", auth.private_key.secret_der()).unwrap();
    std::fs::write("/run/lns/ready", b"ready").unwrap();
    // The gateway blocks outbound L2TP before XFRM installs the exact
    // child policy. Do not perform even a connected route lookup earlier.
    let expected: SocketAddr = "192.0.2.4:45020".parse().unwrap();
    assert_eq!(socket.peek_from(&mut [0; 1]).unwrap().1, expected);
    socket.connect(expected).unwrap();
    let mut server = Lns(socket, Protection::GuestXfrm);
    server.setup(&mut tls);
    assert_eq!(tls.peer_certificates().unwrap()[0], auth.chain[0]);
    serve(server).await;
}

async fn serve(server: Lns) {
    let mut protection = server.1;
    let (net, mut chan) = stack(REMOTE);
    server.0.set_nonblocking(true).unwrap();
    let endpoint = tokio::net::UdpSocket::from_std(server.0).unwrap();
    let echo = respond(&net);
    let mut buf = [0; 2048];
    {
        tokio::pin!(echo);
        loop {
            tokio::select! {
                biased;
                _ = &mut echo => unreachable!(),
                n = endpoint.recv(&mut buf) => {
                    let data = protection.open(&buf[..n.unwrap()]);
                    if data.starts_with(&[0xc8, 2]) {
                        assert_eq!(&data[4..12], &[0, 5, 0, 0, 0, 4, 0, 2]);
                        assert_eq!(&data[18..20], &[0, 4]);
                        endpoint.send(&protection.seal(&ack(2, 5))).await.unwrap();
                        break;
                    }
                    let p = data.strip_prefix(SERVER_HEADER).unwrap().strip_prefix(&[255, 3, 0, 0x21]).unwrap();
                    chan.to_netstack.send(p.to_vec().into()).await.unwrap();
                },
                Some(ip) = chan.from_netstack.recv() => {
                    let data = [CLIENT_HEADER, &[255, 3, 0, 0x21], ip.as_ref()].concat();
                    let data = protection.seal(&data);
                    assert_eq!(endpoint.send(&data).await.unwrap(), data.len());
                }
            }
        }
    }
    net.shutdown().await;
}

fn guest_auth() -> Result<EapTls, VpnError> {
    Ok(EapTls {
        identity: "anonymous".into(),
        server: Gateway {
            name: "auth.test".into(),
            ca: std::fs::read("/run/client/ca.der")?.into(),
        },
        chain: vec![std::fs::read("/run/client/client.der")?.into()],
        private_key: PrivateKeyDer::try_from(std::fs::read("/run/client/key.der")?).unwrap(),
    })
}

async fn traffic(
    ex: &Exchanger,
    client: &mut ReviewTransport,
    auth: EapTls,
) -> Result<(), VpnError> {
    let mut link = data::setup(ex, client, IDS, auth, LOCAL, REMOTE).await?;
    assert_eq!(link.mtu(), 1024);
    eprintln!("l2tp: mutual PPP and IPCP");
    let (net, chan) = stack(LOCAL);
    tokio::select! {
        _ = exercise(&net) => {},
        result = data::relay(ex, &mut link, chan) => return result,
    }
    net.shutdown().await;
    data::stop(ex, link).await
}

#[tokio::test]
#[ignore = "stock strongSwan with scripted PPP inside isolated guest"]
async fn scripted_ppp() {
    let (ex, mut client) = connected().await;
    let result = tokio::time::timeout(
        Duration::from_secs(27),
        traffic(&ex, &mut client, guest_auth().unwrap()),
    )
    .await;
    let delete = close(&ex, client).await;
    result.unwrap().unwrap();
    delete.unwrap();
    eprintln!("l2tp: protected StopCCN and IKE DELETE");
}

pub(in crate::handshake) async fn local_echo(client: &mut ReviewTransport, peer: Transport) {
    let responder = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    responder
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let ex = Exchanger::connect(
        responder.local_addr().unwrap(),
        vpn_core::ConnectDeadline::new(Duration::from_secs(10), Duration::ZERO),
    )
    .await
    .unwrap();
    responder.connect(ex.local_addr().unwrap()).unwrap();
    let (auth, mut tls) = peer::identities(true);
    let cert = auth.chain[0].clone();
    let peer = async {
        let server = tokio::task::spawn_blocking(move || {
            let mut server = Lns(responder, Protection::Loopback(Box::new(peer)));
            server.setup(&mut tls);
            assert_eq!(tls.peer_certificates().unwrap()[0], cert);
            server
        })
        .await
        .unwrap();
        serve(server).await;
    };
    tokio::time::timeout(Duration::from_secs(12), async {
        let ((), result) = tokio::join!(peer, traffic(&ex, client, auth));
        result.unwrap();
    })
    .await
    .unwrap();
}
