//! In-memory peer with real ephemeral TLS identities. The opaque transport
//! is a test double for the ESP boundary, not an ESP implementation.
use super::*;
use crate::{Gateway, Ids, Message, wire};
use rustls::ServerConnection;
use std::{cell::RefCell, num::NonZeroU16, rc::Rc};

#[path = "../../tests/common/eap_tls.rs"]
mod peer;
use peer::identities;

#[derive(Default)]
struct Channel {
    next: u32,
    incoming: Option<Vec<u8>>,
    outgoing: Option<Vec<u8>>,
    lost: bool,
}

#[derive(Clone, Default)]
struct Tokens(Rc<RefCell<Channel>>);

impl Tokens {
    fn issue(&self, data: Vec<u8>) -> [u8; 4] {
        let mut c = self.0.borrow_mut();
        c.next += 1;
        c.incoming = Some(data);
        c.next.to_be_bytes()
    }

    fn unwrap_ppp(&self, token: u32) -> Vec<u8> {
        let mut c = self.0.borrow_mut();
        assert_eq!(c.next, token);
        let frame = c.outgoing.take().unwrap();
        assert_eq!(&frame[..6], &[0, 2, 0, 30, 0, 40]);
        frame[6..].to_vec()
    }
}

impl EspTransport for Tokens {
    type Packet = u32;
    type Failure = ();
    fn seal(&mut self, frame: &[u8]) -> Result<u32, ()> {
        let mut c = self.0.borrow_mut();
        c.next += 1;
        c.outgoing = Some(frame.to_vec());
        Ok(c.next)
    }

    fn open(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        let mut c = self.0.borrow_mut();
        if c.lost {
            return Err(());
        }
        if packet == c.next.to_be_bytes() {
            Ok(c.incoming.take())
        } else {
            Ok(None)
        }
    }
}

fn nz(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n).unwrap()
}

const REQUEST: [u8; 14] = [0xc0, 0x21, 1, 8, 0, 12, 1, 4, 4, 0, 3, 4, 0xc2, 0x27];
const ACK: [u8; 6] = [0xc0, 0x21, 2, 1, 0, 4];
const IDENTITY: [u8; 7] = [0xc2, 0x27, 1, 1, 0, 5, 1];
const ADDRESS: [u8; 12] = [0x80, 0x21, 1, 9, 0, 10, 3, 6, 192, 0, 2, 1];

struct Client {
    setup: PppSetup<Tokens>,
    wire: Tokens,
}

impl Client {
    fn new(auth: EapTls) -> Self {
        let wire = Tokens::default();
        let ids = Ids {
            tunnel: nz(10),
            session: nz(20),
        };
        let (mut call, _) = ProtectedCall::start(wire.clone(), ids, 7, 1_000_000).unwrap();
        for frame in [
            wire::encode(10, 0, 0, 1, Message::StartReply(nz(30))),
            wire::encode(10, 0, 1, 2, Message::Ack),
            wire::encode(10, 20, 1, 3, Message::ReplyCall(nz(40))),
            wire::encode(10, 0, 2, 4, Message::Ack),
        ] {
            call.receive(&wire.issue(frame)).unwrap();
        }
        let (setup, token) = PppSetup::start(call, auth).unwrap();
        assert_eq!(wire.unwrap_ppp(token), CONFIGURE);
        Self { setup, wire }
    }

    fn send(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, PppError<()>> {
        let token = self.wire.issue(wire::data(10, 20, frame).unwrap());
        let reply = self.setup.receive(&token)?;
        Ok(reply.map(|t| self.wire.unwrap_ppp(t)))
    }

    fn lcp(&mut self) {
        assert_eq!(self.setup.receive(&ADDRESS), Ok(None)); // not a transport token
        let retry = self.setup.retransmit().unwrap().unwrap();
        assert_eq!(self.wire.unwrap_ppp(retry), CONFIGURE);
        let mut ack = REQUEST;
        ack[2] = 2;
        for _ in 0..2 {
            assert_eq!(self.send(&REQUEST).unwrap().unwrap()[2..], ack);
        }
        assert_eq!(self.send(&IDENTITY), Ok(None)); // not both directions
        assert_eq!(self.send(&ACK), Ok(None));
        assert_eq!(self.send(&ADDRESS), Ok(None)); // not authenticated
        let response = self.send(&IDENTITY).unwrap().unwrap();
        assert_eq!(&response[9..], b"anonymous");
        assert_eq!(self.send(&IDENTITY), Ok(Some(response)));
        assert_eq!(self.setup.retransmit(), Ok(None));
    }

    fn eap(&mut self, body: &[u8]) -> Result<Vec<u8>, PppError<()>> {
        let packet = self.send(&[&EAP[..], body].concat())?.unwrap();
        assert_eq!(&packet[..4], &[255, 3, 0xc2, 0x27]);
        assert_eq!(&packet[4..6], &[2, body[1]]);
        assert_eq!(packet[8], 13);
        Ok(packet[4..].to_owned())
    }

    // Independent TLS server; exercise both directions of EAP fragmentation.
    fn tls(&mut self, tls: &mut ServerConnection) -> Result<u8, PppError<()>> {
        self.lcp();
        peer::handshake(tls, |packet| self.eap(packet))
    }
}

#[test]
fn mutual_tls_then_matched_success_then_two_way_ipcp() {
    let (auth, mut tls) = identities(true);
    let leaf = auth.chain[0].clone();
    let mut client = Client::new(auth);
    let id = client.tls(&mut tls).unwrap();
    assert_eq!(tls.peer_certificates().unwrap()[0], leaf);
    assert_eq!(client.send(&ADDRESS), Ok(None)); // TLS alone is insufficient
    assert_eq!(client.setup.link(), None);
    let first = client.send(&[0xc2, 0x27, 3, id, 0, 4]).unwrap().unwrap();
    assert_eq!(first, Ipcp::start(1).1);
    let request = client
        .send(&[0x80, 0x21, 3, 1, 0, 10, 3, 6, 192, 0, 2, 2])
        .unwrap()
        .unwrap();
    let retry = client.setup.retransmit().unwrap().unwrap();
    assert_eq!(client.wire.unwrap_ppp(retry), request);
    let mut ack = request;
    ack[4] = 2;
    assert_eq!(client.send(&ack), Ok(None));
    assert_eq!(client.setup.retransmit(), Ok(None));
    assert_eq!(client.setup.link(), None);
    let reply = client.send(&ADDRESS).unwrap().unwrap();
    assert_eq!(reply[4], 2);
    let (call, params) = client.setup.finish().unwrap();
    assert_eq!(call.phase(), Phase::Ppp);
    assert_eq!(
        params,
        PppLink {
            local: Ipv4Addr::new(192, 0, 2, 2),
            remote: Ipv4Addr::new(192, 0, 2, 1),
            peer_mru: 1024
        }
    );
}

#[test]
fn wrong_server_or_no_client_auth_cannot_unlock_ipcp() {
    for mutual in [false, true] {
        let (mut auth, mut tls) = identities(mutual);
        if mutual {
            auth.server.name = "other.test".into();
        }
        let mut client = Client::new(auth);
        assert_eq!(client.tls(&mut tls), Err(PppError::Authentication));
        assert_eq!(client.setup.phase(), Phase::Closed);
        assert!(client.setup.finish().is_none());
    }
}

#[test]
fn no_success_without_protected_indicator_and_matching_identifier() {
    for finish_tls in [false, true] {
        let (auth, mut tls) = identities(true);
        let mut client = Client::new(auth);
        let id = if finish_tls {
            client.tls(&mut tls).unwrap() + 1
        } else {
            client.lcp();
            1
        };
        assert_eq!(
            client.send(&[0xc2, 0x27, 3, id, 0, 4]),
            Err(PppError::Authentication)
        );
        assert_eq!(client.setup.phase(), Phase::Closed);
        assert!(client.setup.finish().is_none());
    }
}

#[test]
fn missing_or_incompatible_auth_and_malformed_lcp_retire_call() {
    for request in [
        &[0xc0, 0x21, 1, 8, 0, 4][..],
        &[0xc0, 0x21, 1, 8, 0, 8, 3, 4, 0xc0, 0x23],
        &[0xc0, 0x21, 1, 8, 0, 6, 3, 0],
        &[0xc0, 0x21, 1, 8, 0, 12, 3, 4, 0xc2, 0x27, 3, 4, 0xc2, 0x27],
    ] {
        let mut client = Client::new(identities(true).0);
        assert!(client.send(request).is_err());
        assert_eq!(client.setup.phase(), Phase::Closed);
        assert!(client.setup.finish().is_none());
    }
}

#[test]
fn retries_bounded_and_cancellation_terminal() {
    let mut client = Client::new(identities(true).0);
    for _ in 0..512 {
        assert!(client.setup.retransmit().unwrap().is_some());
    }
    assert_eq!(client.setup.retransmit(), Err(PppError::Limit));
    assert_eq!(client.setup.phase(), Phase::Closed);
    let mut client = Client::new(identities(true).0);
    client.lcp();
    client.setup.close();
    assert_eq!(client.setup.phase(), Phase::Closed);
    assert!(client.setup.finish().is_none());
}

#[test]
fn losing_protection_or_receiving_stop_interrupts_auth() {
    let mut client = Client::new(identities(true).0);
    client.lcp();
    client.wire.0.borrow_mut().lost = true;
    assert_eq!(
        client.send(&IDENTITY),
        Err(PppError::Protected(ProtectedError::ProtectionLost(())))
    );
    assert_eq!(client.setup.phase(), Phase::Closed);
    let mut client = Client::new(identities(true).0);
    client.lcp();
    let stop = wire::encode(10, 0, 2, 4, Message::Stop(nz(30)));
    for _ in 0..2 {
        assert!(
            client
                .setup
                .receive(&client.wire.issue(stop.clone()))
                .unwrap()
                .is_some()
        );
        assert_eq!(client.setup.phase(), Phase::Draining);
    }
    assert!(client.setup.finish().is_none());
}

#[test]
fn unsupported_compression_rejected_then_eap_and_echo_can_coexist() {
    let mut client = Client::new(identities(true).0);
    assert_eq!(client.send(&ACK), Ok(None));
    let both = [0xc0, 0x21, 1, 6, 0, 12, 3, 4, 0xc2, 0x27, 7, 2, 8, 2];
    let rejected = client.send(&both).unwrap().unwrap();
    assert_eq!(rejected, [255, 3, 0xc0, 0x21, 4, 6, 0, 8, 7, 2, 8, 2]);
    assert_eq!(client.send(&IDENTITY), Ok(None));
    assert!(client.send(&REQUEST).unwrap().is_some());
    let identity = client.send(&IDENTITY).unwrap().unwrap();
    let echo = client
        .send(&[0xc0, 0x21, 9, 2, 0, 9, 1, 2, 3, 4, 5])
        .unwrap()
        .unwrap();
    assert_eq!(echo, [255, 3, 0xc0, 0x21, 10, 2, 0, 9, 0, 0, 0, 0, 5]);
    assert_eq!(client.send(&IDENTITY), Ok(Some(identity)));
    assert_eq!(
        client.send(&[0xc2, 0x27, 4, 1, 0, 4]),
        Err(PppError::Authentication)
    );
    assert_eq!(client.setup.phase(), Phase::Closed);
}

#[test]
fn invalid_profile_and_early_start_refused() {
    let ids = Ids {
        tunnel: nz(10),
        session: nz(20),
    };
    let (call, _) = ProtectedCall::start(Tokens::default(), ids, 7, 1_000_000).unwrap();
    assert!(matches!(
        PppSetup::start(call, identities(true).0),
        Err(PppError::State)
    ));
    let mut auth = identities(true).0;
    auth.identity.clear();
    let client = Client::new(identities(true).0);
    assert!(matches!(
        PppSetup::start(client.setup.call, auth),
        Err(PppError::Authentication)
    ));
}
