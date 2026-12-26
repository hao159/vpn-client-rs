//! In-memory peer with real ephemeral TLS identities. The opaque transport
//! is a test double for the ESP boundary, not an ESP implementation.
use super::*;
use crate::{ChapCredentials, EapTls, Gateway, Ids, Message, wire};
use rustls::ServerConnection;
use std::{
    cell::RefCell,
    num::NonZeroU16,
    rc::Rc,
    time::{Duration, Instant},
};

#[path = "../../tests/common/eap_tls.rs"]
mod peer;
use peer::identities;
use vpn_ppp_eap::testing::ChapServer;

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
    /// The MRU our Configure-Request asks for.
    mru: Option<u16>,
}

impl Client {
    fn new(auth: impl Into<PppAuth>) -> Self {
        Self::with(auth, PppOptions::default())
    }

    fn with(auth: impl Into<PppAuth>, options: PppOptions) -> Self {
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
        let (setup, token) = PppSetup::start_with(call, auth, options).unwrap();
        assert_eq!(wire.unwrap_ppp(token), configure_request(1, options.mru));
        Self {
            setup,
            wire,
            mru: options.mru,
        }
    }

    fn send(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, PppError<()>> {
        let token = self.wire.issue(wire::data(10, 20, frame).unwrap());
        let reply = self.setup.receive(&token)?;
        Ok(reply.map(|t| self.wire.unwrap_ppp(t)))
    }

    fn lcp(&mut self) {
        assert_eq!(self.setup.receive(&ADDRESS), Ok(None)); // not a transport token
        let retry = self.setup.retransmit().unwrap().unwrap();
        let ours = configure_request(1, self.mru);
        assert_eq!(self.wire.unwrap_ppp(retry), ours);
        let mut ack = REQUEST;
        ack[2] = 2;
        for _ in 0..2 {
            assert_eq!(self.send(&REQUEST).unwrap().unwrap()[2..], ack);
        }
        assert_eq!(self.send(&IDENTITY), Ok(None)); // not both directions
        let mut our_ack = ours[2..].to_vec();
        our_ack[2] = 2;
        assert_eq!(self.send(&our_ack), Ok(None));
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
            peer_mru: 1024,
            mru: 1500,
            dns: Vec::new(),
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
fn eap_policy_option_admits_the_incremented_success_id() {
    let options = PppOptions {
        eap: EapTlsPolicy {
            allow_tls12: true,
            success_id_plus_one: true,
        },
        ..PppOptions::default()
    };
    let (auth, mut tls) = identities(true);
    let mut client = Client::with(auth, options);
    let id = client.tls(&mut tls).unwrap();
    let first = client
        .send(&[0xc2, 0x27, 3, id.wrapping_add(1), 0, 4])
        .unwrap()
        .unwrap();
    assert_eq!(first, Ipcp::start(1).1);
}

/// The peer repeats its request when our Ack was lost, and may number it anew.
#[test]
fn a_repeated_lcp_request_with_a_new_identifier_is_acknowledged_again() {
    let mut client = Client::new(identities(true).0);
    client.lcp();
    let mut again = REQUEST;
    again[3] = again[3].wrapping_add(1);
    let mut ack = again;
    ack[2] = 2;
    assert_eq!(client.send(&again).unwrap().unwrap()[2..], ack);
    assert!(client.send(&IDENTITY).unwrap().is_some(), "EAP goes on");

    // Other options are a renegotiation, whatever the identifier.
    let mut other = again;
    *other.last_mut().unwrap() ^= 1;
    assert!(client.send(&other).is_err());
    assert_eq!(client.setup.phase(), Phase::Closed);
}

/// pppd starts over with another magic number when its Ack to us was lost.
#[test]
fn the_peer_may_start_over_until_authentication_begins() {
    let mut client = Client::new(identities(true).0);
    let request = |id: u8, magic: u8, auth: u8| {
        let mut out = vec![0xc0, 0x21, 1, id, 0, 14, 3, 4, 0xc2, auth];
        out.extend([5, 6, magic, 0, 0, 1]);
        out
    };
    let ack = |mut request: Vec<u8>| {
        request[2] = 2;
        Ok(Some([&[255, 3][..], &request].concat()))
    };
    let mut ours = configure_request(1, None)[2..].to_vec();
    ours[2] = 2;
    let first = request(1, 7, 0x27);
    assert_eq!(client.send(&first), ack(first.clone()));
    // It asks for compression again, which we reject; nothing else goes on meanwhile.
    let mut compressed = request(2, 8, 0x27);
    compressed[5] += 2;
    compressed.extend([7, 2]);
    let reject = vec![255, 3, 0xc0, 0x21, 4, 2, 0, 6, 7, 2];
    assert_eq!(client.send(&compressed), Ok(Some(reject)));
    assert_eq!(client.send(&ours), Ok(None));
    assert_eq!(client.send(&IDENTITY), Ok(None), "no agreed request");
    // Our request is acknowledged already when the reduced one arrives.
    let second = request(3, 8, 0x27);
    assert_eq!(client.send(&second), ack(second.clone()));
    assert_eq!(
        client.setup.setup.as_ref().unwrap().peer_magic,
        [8, 0, 0, 1]
    );
    assert!(client.send(&IDENTITY).unwrap().is_some(), "EAP begins");
    assert_eq!(client.send(&request(4, 9, 0x27)), Err(PppError::Link));

    // Its first Ack and its changed request were both lost: the second Ack comes first.
    let mut client = Client::new(identities(true).0);
    assert_eq!(client.send(&first), ack(first.clone()));
    assert_eq!(client.send(&ours), Ok(None));
    assert_eq!(client.send(&second), ack(second.clone()));
    assert_eq!(
        client.setup.setup.as_ref().unwrap().peer_magic,
        [8, 0, 0, 1]
    );

    // Starting over does not open the way to another authentication method.
    let mut client = Client::new(identities(true).0);
    let first = request(1, 7, 0x27);
    assert_eq!(client.send(&first), ack(first.clone()));
    assert!(client.send(&request(2, 8, 0x23)).is_err());
    assert_eq!(client.setup.phase(), Phase::Closed);
}

/// The peer opens the link before us when its Ack to us was lost.
#[test]
fn an_echo_before_the_link_is_open_is_discarded() {
    let mut client = Client::new(identities(true).0);
    // Echo-Request, Echo-Reply and Discard-Request.
    for code in 9..=11 {
        let echo = [0xc0, 0x21, code, 1, 0, 8, 1, 2, 3, 4];
        assert_eq!(client.send(&echo), Ok(None));
    }
    client.lcp();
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

#[test]
fn peer_terminate_during_setup_is_acked_and_the_call_comes_back() {
    let mut client = Client::new(identities(true).0);
    client.lcp();
    let terminate = [0xc0, 0x21, 5, 3, 0, 4];
    assert_eq!(
        client.send(&terminate),
        Ok(Some(vec![255, 3, 0xc0, 0x21, 6, 3, 0, 4]))
    );
    assert_eq!(client.setup.phase(), Phase::Closed);
    assert_eq!(client.send(&IDENTITY), Err(PppError::State));
    assert_eq!(client.setup.retransmit(), Err(PppError::State));
    let mut call = client.setup.into_call();
    assert_eq!(call.phase(), Phase::Ppp, "the call itself stays open");
    assert!(call.request_disconnect().is_ok());
}

#[test]
fn unknown_lcp_code_during_setup_gets_code_reject_and_setup_goes_on() {
    let mut client = Client::new(identities(true).0);
    let unknown = [0xc0, 0x21, 12, 4, 0, 6, 0xaa, 0xbb];
    assert_eq!(
        client.send(&unknown),
        Ok(Some(vec![
            255, 3, 0xc0, 0x21, 7, 1, 0, 10, 12, 4, 0, 6, 0xaa, 0xbb
        ]))
    );
    client.lcp();
    assert_ne!(client.setup.phase(), Phase::Closed);
}

#[test]
fn a_refused_start_hands_the_call_back() {
    let client = Client::new(identities(true).0);
    let mut auth = identities(true).0;
    auth.identity.clear();
    let Err((mut call, error)) =
        PppSetup::try_start(client.setup.into_call(), auth, PppOptions::default())
    else {
        panic!("an empty identity is refused");
    };
    assert_eq!(error, PppError::Authentication);
    assert!(call.request_disconnect().is_ok());
}

const CCP: [u8; 10] = [0x80, 0xfd, 1, 1, 0, 8, 18, 4, 0, 1];
const IPV6CP: [u8; 16] = [0x80, 0x57, 1, 1, 0, 14, 1, 10, 1, 2, 3, 4, 5, 6, 7, 8];

fn protocol_reject(id: u8, frame: &[u8]) -> Vec<u8> {
    let len = (4 + frame.len()) as u16;
    [&[255, 3, 0xc0, 0x21, 8, id][..], &len.to_be_bytes(), frame].concat()
}

/// Run LCP and mutual EAP-TLS to the EAP-Success, then return the client
/// with its first IPCP request.
fn authenticated(options: PppOptions, before_tls: &[u8]) -> (Client, Vec<u8>) {
    let (auth, mut tls) = identities(true);
    let mut client = Client::with(auth, options);
    client.lcp();
    if !before_tls.is_empty() {
        let reply = client.send(before_tls).unwrap().unwrap();
        assert_eq!(reply, protocol_reject(1, before_tls));
    }
    let id = peer::handshake(&mut tls, |packet| client.eap(packet)).unwrap();
    let first = client.send(&[0xc2, 0x27, 3, id, 0, 4]).unwrap().unwrap();
    (client, first)
}

#[test]
fn unknown_lcp_option_gets_config_reject() {
    let mut client = Client::new(identities(true).0);
    // Stock pppd: mru, asyncmap, auth eap, magic, pcomp, accomp; plus an
    // unassigned option type.
    let stock = [
        0xc0, 0x21, 1, 1, 0, 32, 1, 4, 4, 0, 2, 6, 0, 0, 0, 0, 3, 4, 0xc2, 0x27, 5, 6, 1, 2, 3, 4,
        7, 2, 8, 2, 200, 4, 9, 9,
    ];
    assert_eq!(
        client.send(&stock).unwrap().unwrap(),
        [
            255, 3, 0xc0, 0x21, 4, 1, 0, 18, 2, 6, 0, 0, 0, 0, 7, 2, 8, 2, 200, 4, 9, 9
        ]
    );
    // pppd then asks again without them, and gets an Ack.
    let request = [
        0xc0, 0x21, 1, 2, 0, 18, 1, 4, 4, 0, 3, 4, 0xc2, 0x27, 5, 6, 1, 2, 3, 4,
    ];
    let mut ack = request.to_vec();
    ack[2] = 2;
    assert_eq!(client.send(&request).unwrap().unwrap()[2..], ack);
    assert_eq!(client.setup.phase(), Phase::Ppp);
}

#[test]
fn ccp_and_ipv6cp_get_protocol_reject_and_the_link_stays() {
    // Before LCP is open, unknown protocols are silently discarded.
    let mut early = Client::new(identities(true).0);
    assert_eq!(early.send(&CCP), Ok(None));

    // CCP right after LCP opens, before authentication.
    let (mut client, first) = authenticated(PppOptions::default(), &CCP);
    assert_eq!(first, Ipcp::start(1).1);
    // Stock pppd: VJ before the address, then IPV6CP before IPCP completes.
    let vj = [
        0x80, 0x21, 1, 1, 0, 16, 2, 6, 0, 0x2d, 0x0f, 1, 3, 6, 192, 0, 2, 1,
    ];
    assert_eq!(
        client.send(&vj).unwrap().unwrap(),
        [255, 3, 0x80, 0x21, 4, 1, 0, 10, 2, 6, 0, 0x2d, 0x0f, 1]
    );
    assert_eq!(
        client.send(&IPV6CP).unwrap().unwrap(),
        protocol_reject(2, &IPV6CP)
    );
    let mut request = client
        .send(&[0x80, 0x21, 3, 1, 0, 10, 3, 6, 192, 0, 2, 2])
        .unwrap()
        .unwrap();
    request[4] = 2;
    assert_eq!(client.send(&request), Ok(None));
    let address = [0x80, 0x21, 1, 2, 0, 10, 3, 6, 192, 0, 2, 1];
    assert_eq!(client.send(&address).unwrap().unwrap()[4], 2);

    let now = Instant::now();
    let (call, link, mut control) = client.setup.open(now).unwrap();
    assert_eq!(call.phase(), Phase::Ppp);
    assert_eq!(link.local, Ipv4Addr::new(192, 0, 2, 2));
    // After IPCP the same protocols are still rejected, with fresh ids.
    assert_eq!(
        control.receive(&IPV6CP),
        Ok(PppFrame::Reply(protocol_reject(3, &IPV6CP)))
    );
    let framed = [&[255, 3][..], &CCP].concat();
    assert_eq!(
        control.receive(&framed),
        Ok(PppFrame::Reply(protocol_reject(4, &CCP)))
    );
    // A long frame is cut to the peer MRU (1024).
    let mut long = vec![0x80, 0x57];
    long.resize(1500, 7);
    let PppFrame::Reply(reject) = control.receive(&long).unwrap() else {
        panic!("expected a Protocol-Reject");
    };
    assert_eq!(reject.len() - 2, 1024 + 2);
    assert_eq!(&reject[6..8], &1024u16.to_be_bytes());
    // The link still carries IPv4.
    let ip = [255, 3, 0, 0x21, 0x45, 0];
    assert_eq!(control.receive(&ip), Ok(PppFrame::Ipv4(&ip[4..])));
    assert_eq!(control.poll(now), Ok(None));
}

#[test]
fn peer_echo_request_is_answered() {
    let now = Instant::now();
    let magic = [1, 2, 3, 4];
    let mut control = PppLinkControl::new(magic, 1024, Ipcp::start(1).0, 0, now);
    let echo = [0xc0, 0x21, 9, 7, 0, 11, 1, 2, 3, 4, 0xaa, 0xbb, 0xcc];
    assert_eq!(
        control.receive(&echo),
        Ok(PppFrame::Reply(vec![
            255, 3, 0xc0, 0x21, 10, 7, 0, 11, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc
        ]))
    );
    // Padding past the LCP length is not echoed back.
    let padded = [&[255, 3][..], &echo, &[0xee, 0xee]].concat();
    assert_eq!(
        control.receive(&padded),
        Ok(PppFrame::Reply(vec![
            255, 3, 0xc0, 0x21, 10, 7, 0, 11, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc
        ]))
    );
    // A foreign magic (a looped-back link) or a truncated echo is dropped.
    let foreign = [0xc0, 0x21, 9, 8, 0, 8, 9, 9, 9, 9];
    assert_eq!(control.receive(&foreign), Ok(PppFrame::Discarded));
    assert_eq!(control.receive(&echo[..8]), Ok(PppFrame::Discarded));
    // A large echo is answered within the peer MRU.
    let mut big = vec![0xc0, 0x21, 9, 9, 0x05, 0xdc, 1, 2, 3, 4];
    big.resize(2 + 1500, 0x55);
    let PppFrame::Reply(reply) = control.receive(&big).unwrap() else {
        panic!("expected an Echo-Reply");
    };
    assert_eq!(reply.len(), 4 + 1024);
    // Termination is acknowledged and ends the link for good.
    let terminate = [0xc0, 0x21, 5, 1, 0, 4];
    assert_eq!(
        control.receive(&terminate),
        Ok(PppFrame::Terminated(vec![255, 3, 0xc0, 0x21, 6, 1, 0, 4]))
    );
    assert_eq!(control.receive(&echo), Err(PppLinkError::Closed));
}

#[test]
fn unknown_lcp_codes_get_code_reject_on_the_open_link() {
    let now = Instant::now();
    let mut control = PppLinkControl::new([1, 2, 3, 4], 8, Ipcp::start(1).0, 4, now);
    let identification = [0xc0, 0x21, 12, 3, 0, 8, 0, 0, 0, 0];
    assert_eq!(
        control.receive(&identification),
        Ok(PppFrame::Reply(vec![
            255, 3, 0xc0, 0x21, 7, 5, 0, 8, 12, 3, 0, 8
        ])),
        "the rejected packet is cut to the peer MRU"
    );
    let time_remaining = [0xc0, 0x21, 13, 4, 0, 4];
    assert_eq!(
        control.receive(&time_remaining),
        Ok(PppFrame::Reply(vec![
            255, 3, 0xc0, 0x21, 7, 6, 0, 8, 13, 4, 0, 4
        ]))
    );
    // A renegotiation still ends the link.
    let request = [0xc0, 0x21, 1, 9, 0, 4];
    assert_eq!(control.receive(&request), Err(PppLinkError::Closed));
}

#[test]
fn three_missed_echo_replies_end_the_link() {
    let start = Instant::now();
    let interval = Duration::from_secs(20);
    let magic = [1, 2, 3, 4];
    let mut control = PppLinkControl::new(magic, 1500, Ipcp::start(1).0, 0, start);
    assert_eq!(control.next_poll(), start + interval);
    assert_eq!(
        control.poll(start + interval - Duration::from_millis(1)),
        Ok(None)
    );
    let request = |id: u8| Some(vec![255, 3, 0xc0, 0x21, 9, id, 0, 8, 0, 0, 0, 0]);

    // A reply to any outstanding request restores the count.
    assert_eq!(control.poll(start + interval), Ok(request(1)));
    assert_eq!(control.poll(start + interval * 2), Ok(request(2)));
    let reply = [0xc0, 0x21, 10, 1, 0, 8, 1, 2, 3, 4];
    assert_eq!(control.receive(&reply), Ok(PppFrame::Discarded));

    // A stalled caller gets one request, not a burst, and the next is
    // scheduled from that poll.
    let late = start + interval * 10;
    assert_eq!(control.poll(late), Ok(request(3)));
    assert_eq!(control.poll(late), Ok(None));
    assert_eq!(control.next_poll(), late + interval);
    // A reply with a foreign magic or an unknown id proves nothing.
    let foreign = [0xc0, 0x21, 10, 3, 0, 8, 9, 9, 9, 9];
    assert_eq!(control.receive(&foreign), Ok(PppFrame::Discarded));
    let unknown = [0xc0, 0x21, 10, 4, 0, 8, 1, 2, 3, 4];
    assert_eq!(control.receive(&unknown), Ok(PppFrame::Discarded));
    assert_eq!(control.poll(late + interval), Ok(request(4)));
    assert_eq!(control.poll(late + interval * 2), Ok(request(5)));
    assert_eq!(
        control.poll(late + interval * 3),
        Err(PppLinkError::Unresponsive)
    );
    assert_eq!(control.receive(&reply), Err(PppLinkError::Closed));
    assert_eq!(control.poll(late + interval * 4), Err(PppLinkError::Closed));
}

#[test]
fn dns_option_reaches_the_link_and_a_lost_ipcp_ack_is_repeated() {
    let options = PppOptions {
        request_dns: true,
        ..PppOptions::default()
    };
    let (mut client, first) = authenticated(options, &[]);
    assert_eq!(first, Ipcp::with_dns(1).1);
    let nak = [
        0x80, 0x21, 3, 1, 0, 22, 3, 6, 192, 0, 2, 2, 129, 6, 198, 51, 100, 1, 131, 6, 198, 51, 100,
        2,
    ];
    let mut request = client.send(&nak).unwrap().unwrap();
    let retry = client.setup.retransmit().unwrap().unwrap();
    assert_eq!(client.wire.unwrap_ppp(retry), request);
    request[4] = 2;
    assert_eq!(client.send(&request), Ok(None));
    let address = [0x80, 0x21, 1, 2, 0, 10, 3, 6, 192, 0, 2, 1];
    let ack = client.send(&address).unwrap().unwrap();
    let (_, link, mut control) = client.setup.open(Instant::now()).unwrap();
    assert_eq!(
        link.dns,
        [
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2)
        ]
    );
    // Our Ack was lost: the repeated request gets the same Ack; a repeated
    // Ack of ours is ignored; any other IPCP is a renegotiation.
    assert_eq!(control.receive(&address), Ok(PppFrame::Reply(ack.clone())));
    let (mut renumbered, mut its_ack) = (address, ack);
    renumbered[3] ^= 0x40;
    its_ack[5] ^= 0x40;
    assert_eq!(control.receive(&renumbered), Ok(PppFrame::Reply(its_ack)));
    assert_eq!(control.receive(&request[2..]), Ok(PppFrame::Discarded));
    let other = [0x80, 0x21, 1, 3, 0, 10, 3, 6, 192, 0, 2, 9];
    assert_eq!(control.receive(&other), Err(PppLinkError::Closed));
}

/// Our LCP request asking for MRU 1400, and the client that sent it.
fn requesting_mru() -> Client {
    let options = PppOptions {
        mru: Some(1400),
        ..PppOptions::default()
    };
    let client = Client::with(identities(true).0, options);
    assert_eq!(
        configure_request(1, options.mru),
        [255, 3, 0xc0, 0x21, 1, 1, 0, 8, 1, 4, 0x05, 0x78]
    );
    client
}

fn requested_mru(client: &Client) -> (bool, Option<u16>) {
    let setup = client.setup.setup.as_ref().unwrap();
    (setup.local_acked, setup.mru)
}

#[test]
fn default_request_carries_no_options() {
    assert_eq!(configure_request(1, None), CONFIGURE);
    let ack = [0xc0, 0x21, 2, 1, 0, 8, 1, 4, 0x05, 0x78];
    let mut client = Client::new(identities(true).0);
    assert_eq!(
        client.send(&ack),
        Err(PppError::Link),
        "not what we asked for"
    );
}

#[test]
fn requested_mru_is_acked() {
    let mut client = requesting_mru();
    // An Ack must repeat our options exactly (RFC 1661 §5.2).
    let short = [0xc0, 0x21, 2, 1, 0, 4];
    assert_eq!(requesting_mru().send(&short), Err(PppError::Link));
    let ack = [0xc0, 0x21, 2, 1, 0, 8, 1, 4, 0x05, 0x78];
    assert_eq!(client.send(&ack), Ok(None));
    assert_eq!(requested_mru(&client), (true, Some(1400)));
    assert_eq!(client.send(&ack), Ok(None), "a duplicate Ack is harmless");
    assert_eq!(client.setup.retransmit(), Ok(None), "nothing outstanding");
    let invalid = PppOptions {
        mru: Some(575),
        ..PppOptions::default()
    };
    let call = requesting_mru().setup.into_call();
    assert!(matches!(
        PppSetup::try_start(call, identities(true).0, invalid),
        Err((_, PppError::Link))
    ));
}

#[test]
fn nak_lowers_the_requested_mru() {
    let mut client = requesting_mru();
    let nak = [0xc0, 0x21, 3, 1, 0, 8, 1, 4, 4, 0];
    let lowered = [255, 3, 0xc0, 0x21, 1, 2, 0, 8, 1, 4, 4, 0];
    assert_eq!(client.send(&nak), Ok(Some(lowered.to_vec())));
    assert_eq!(requested_mru(&client), (false, Some(1024)));
    let retry = client.setup.retransmit().unwrap().unwrap();
    assert_eq!(client.wire.unwrap_ppp(retry), lowered, "the new request");
    assert_eq!(client.send(&nak), Ok(None), "a stale id is discarded");
    let stale_reject = [0xc0, 0x21, 4, 1, 0, 8, 1, 4, 0x05, 0x78];
    assert_eq!(client.send(&stale_reject), Ok(None), "so is a stale Reject");
    assert_eq!(requested_mru(&client), (false, Some(1024)));

    let mut client = requesting_mru();
    let ack = [0xc0, 0x21, 2, 2, 0, 8, 1, 4, 4, 0];
    assert_eq!(client.send(&nak), Ok(Some(lowered.to_vec())));
    assert_eq!(client.send(&ack), Ok(None));
    assert_eq!(requested_mru(&client), (true, Some(1024)));

    // We never raise our MRU, nor go below 576.
    for mru in [1401_u16, 575] {
        let [hi, lo] = mru.to_be_bytes();
        let nak = [0xc0, 0x21, 3, 1, 0, 8, 1, 4, hi, lo];
        assert_eq!(requesting_mru().send(&nak), Err(PppError::Link), "{mru}");
    }
}

#[test]
fn reject_drops_the_mru_option() {
    let mut client = requesting_mru();
    let reject = [0xc0, 0x21, 4, 1, 0, 8, 1, 4, 0x05, 0x78];
    let plain = [255, 3, 0xc0, 0x21, 1, 2, 0, 4];
    assert_eq!(client.send(&reject), Ok(Some(plain.to_vec())));
    assert_eq!(requested_mru(&client), (false, None));
    assert_eq!(client.send(&[0xc0, 0x21, 2, 2, 0, 4]), Ok(None));
    assert_eq!(requested_mru(&client), (true, None));

    // A Reject must name only options we sent.
    let other = [0xc0, 0x21, 4, 1, 0, 8, 1, 4, 0x05, 0xdc];
    assert_eq!(requesting_mru().send(&other), Err(PppError::Link));
}

/// The open link of a client that negotiated with `options`.
fn opened(options: PppOptions) -> PppLinkControl {
    let (mut client, _) = authenticated(options, &[]);
    let mut request = client
        .send(&[0x80, 0x21, 3, 1, 0, 10, 3, 6, 192, 0, 2, 2])
        .unwrap()
        .unwrap();
    request[4] = 2;
    assert_eq!(client.send(&request), Ok(None));
    let address = [0x80, 0x21, 1, 2, 0, 10, 3, 6, 192, 0, 2, 1];
    assert_eq!(client.send(&address).unwrap().unwrap()[4], 2);
    client.setup.open(Instant::now()).unwrap().2
}

#[test]
fn late_ack_of_our_request_is_discarded_on_the_open_link() {
    let mru = PppOptions {
        mru: Some(1400),
        ..PppOptions::default()
    };
    for (options, ack) in [
        (PppOptions::default(), &[0xc0, 0x21, 2, 1, 0, 4][..]),
        (mru, &[0xc0, 0x21, 2, 1, 0, 8, 1, 4, 0x05, 0x78][..]),
    ] {
        let mut control = opened(options);
        assert_eq!(control.receive(ack), Ok(PppFrame::Discarded), "{ack:?}");
        // An Ack of anything else is a renegotiation.
        let other = [0xc0, 0x21, 2, 1, 0, 8, 1, 4, 0x05, 0xdc];
        assert_eq!(control.receive(&other), Err(PppLinkError::Closed));
    }
}

#[test]
fn a_slow_nak_answered_twice_still_completes_the_negotiation() {
    let mut client = requesting_mru();
    // No answer in time: our request goes out again with the same id.
    let retry = client.setup.retransmit().unwrap().unwrap();
    assert_eq!(
        client.wire.unwrap_ppp(retry),
        [255, 3, 0xc0, 0x21, 1, 1, 0, 8, 1, 4, 0x05, 0x78]
    );
    // The peer Naks both copies; the second answers a request we replaced.
    let nak = [0xc0, 0x21, 3, 1, 0, 8, 1, 4, 4, 0];
    let lowered = [255, 3, 0xc0, 0x21, 1, 2, 0, 8, 1, 4, 4, 0];
    assert_eq!(client.send(&nak), Ok(Some(lowered.to_vec())));
    assert_eq!(client.send(&nak), Ok(None));
    assert_eq!(client.send(&[0xc0, 0x21, 2, 2, 0, 8, 1, 4, 4, 0]), Ok(None));
    assert_eq!(requested_mru(&client), (true, Some(1024)));
    let mut ack = REQUEST;
    ack[2] = 2;
    assert_eq!(client.send(&REQUEST).unwrap().unwrap()[2..], ack);
    assert_eq!(client.setup.phase(), Phase::Ppp);
}

#[test]
fn replies_to_a_large_peer_mru_fit_the_link_frame() {
    // The peer accepts 1500, but our frames carry at most LCP_REPLY_LIMIT.
    let now = Instant::now();
    let magic = [1, 2, 3, 4];
    let mut control = PppLinkControl::new(magic, 1500, Ipcp::start(1).0, 0, now);
    let mut echo = vec![0xc0, 0x21, 9, 7, 0x05, 0xdc];
    echo.extend(magic);
    echo.resize(2 + 1500, 0x5a);
    let Ok(PppFrame::Reply(reply)) = control.receive(&echo) else {
        panic!("no echo reply");
    };
    assert_eq!(reply.len(), 4 + LCP_REPLY_LIMIT);
    assert_eq!(&reply[..8], &[255, 3, 0xc0, 0x21, 10, 7, 0x05, 0x78]);
    let mut unknown = vec![0x80, 0xfd];
    unknown.resize(1500, 0x5a);
    let Ok(PppFrame::Reply(reject)) = control.receive(&unknown) else {
        panic!("no protocol reject");
    };
    assert_eq!(reject.len(), 4 + LCP_REPLY_LIMIT);
    let mut code = vec![0xc0, 0x21, 200, 1, 0x05, 0xdc];
    code.resize(2 + 1500, 0x5a);
    let Ok(PppFrame::Reply(reject)) = control.receive(&code) else {
        panic!("no code reject");
    };
    assert_eq!(reject.len(), 4 + LCP_REPLY_LIMIT);
    assert_eq!(&reject[6..8], &[0x05, 0x78]);
}

#[test]
fn an_echo_during_setup_is_answered_within_the_link_frame() {
    let mut client = Client::new(identities(true).0);
    assert_eq!(client.send(&ACK), Ok(None));
    // No MRU option: the peer accepts the default 1500.
    let request = [0xc0, 0x21, 1, 2, 0, 14, 3, 4, 0xc2, 0x27, 5, 6, 1, 2, 3, 4];
    let mut ack = request.to_vec();
    ack[2] = 2;
    assert_eq!(client.send(&request).unwrap().unwrap()[2..], ack);
    let mut echo = vec![0xc0, 0x21, 9, 7, 0x05, 0xdc, 1, 2, 3, 4];
    echo.resize(2 + 1500, 0x5a);
    let reply = client.send(&echo).unwrap().unwrap();
    assert_eq!(reply.len(), 4 + LCP_REPLY_LIMIT);
    assert_eq!(&reply[..8], &[255, 3, 0xc0, 0x21, 10, 7, 0x05, 0x78]);
}

/// MRU 1450, MS-CHAPv2, magic.
const CHAP_REQUEST: [u8; 21] = [
    0xc0, 0x21, 1, 8, 0, 19, 1, 4, 5, 0xaa, 3, 5, 0xc2, 0x23, 0x81, 5, 6, 1, 2, 3, 4,
];

fn chap_client(password: &str) -> Client {
    let credentials = ChapCredentials::new("user".into(), &password.to_owned().into()).unwrap();
    Client::new(credentials)
}

/// Opens LCP with MS-CHAPv2 and returns the response to `server`'s challenge.
fn chap_response(client: &mut Client, server: &ChapServer) -> Vec<u8> {
    let challenge = [&CHAP[..], &server.challenge(5)].concat();
    assert_eq!(client.send(&challenge), Ok(None), "LCP is not open");
    let mut ack = CHAP_REQUEST;
    ack[2] = 2;
    assert_eq!(client.send(&CHAP_REQUEST).unwrap().unwrap()[2..], ack);
    assert_eq!(client.send(&ACK), Ok(None));
    let response = client.send(&challenge).unwrap().unwrap();
    assert_eq!(response[..5], [255, 3, 0xc2, 0x23, 2]);
    assert_eq!(client.send(&challenge), Ok(Some(response.clone())));
    // A lost response is ours to repeat: the server may only wait.
    let retry = client.setup.retransmit().unwrap().unwrap();
    assert_eq!(client.wire.unwrap_ppp(retry), response);
    response[4..].to_vec()
}

#[test]
fn mschapv2_opens_ipcp_only_after_the_server_proved_the_password() {
    let mut server = ChapServer::new("user", "secret");
    let mut client = chap_client("secret");
    let response = chap_response(&mut client, &server);
    assert_eq!(client.send(&ADDRESS), Ok(None), "not authenticated");
    let success = [&CHAP[..], &server.verdict(&response)].concat();
    let mut request = client.send(&success).unwrap().unwrap();
    assert_eq!(request, Ipcp::start(1).1);
    assert_eq!(client.send(&success), Ok(None), "a repeated verdict");
    request = client
        .send(&[0x80, 0x21, 3, 1, 0, 10, 3, 6, 192, 0, 2, 2])
        .unwrap()
        .unwrap();
    request[4] = 2;
    assert_eq!(client.send(&request), Ok(None));
    assert!(client.send(&ADDRESS).unwrap().is_some());
    let (_, link, mut control) = client.setup.open(Instant::now()).unwrap();
    assert_eq!(link.peer_mru, 1450);
    assert_eq!(control.receive(&success), Ok(PppFrame::Discarded));
}

#[test]
fn mschapv2_failures_end_the_setup() {
    let mut server = ChapServer::new("user", "secret");
    let mut client = chap_client("guess");
    let response = chap_response(&mut client, &server);
    let failure = [&CHAP[..], &server.verdict(&response)].concat();
    let Err(PppError::Refused(text)) = client.send(&failure) else {
        panic!("not refused");
    };
    assert!(text.starts_with("E=691"), "{text}");
    assert_eq!(client.setup.phase(), Phase::Closed);

    // A server that accepts anything cannot compute the proof.
    let mut rogue = ChapServer::new("user", "other");
    let mut client = chap_client("secret");
    let response = chap_response(&mut client, &rogue);
    let mut verdict = rogue.verdict(&response);
    verdict[0] = 3;
    assert!(rogue.keys.is_none());
    let forged = [&CHAP[..], &verdict].concat();
    assert_eq!(client.send(&forged), Err(PppError::Authentication));
    assert_eq!(client.setup.phase(), Phase::Closed);
}

#[test]
fn an_mschapv2_link_acks_no_other_authentication() {
    // PAP, MS-CHAPv1, CHAP-MD5 and EAP are answered with MS-CHAPv2, a few times.
    let others: [&[u8]; 4] = [
        &[3, 4, 0xc0, 0x23],
        &[3, 5, 0xc2, 0x23, 0x80],
        &[3, 5, 0xc2, 0x23, 5],
        &[3, 4, 0xc2, 0x27],
    ];
    let mut client = chap_client("secret");
    for id in 0..=MAX_AUTH_NAKS {
        let other = others[usize::from(id) % others.len()];
        let len = 4 + other.len() as u8;
        let request = [&[0xc0, 0x21, 1, id, 0, len], other].concat();
        let answer = client.send(&request);
        if id < MAX_AUTH_NAKS {
            let nak = [255, 3, 0xc0, 0x21, 3, id, 0, 9, 3, 5, 0xc2, 0x23, 0x81];
            assert_eq!(answer, Ok(Some(nak.to_vec())));
        } else {
            assert_eq!(answer, Err(PppError::Authentication));
        }
    }
    // No authentication at all is refused at once.
    let mut client = chap_client("secret");
    assert_eq!(
        client.send(&[0xc0, 0x21, 1, 8, 0, 4]),
        Err(PppError::Authentication)
    );
    // An EAP-TLS link still refuses MS-CHAPv2.
    let mut client = Client::new(identities(true).0);
    assert!(client.send(&CHAP_REQUEST).is_err());
}
