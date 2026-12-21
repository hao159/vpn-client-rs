//! The scripted LNS of the transport review, on plaintext L2TP payloads: the side of a
//! transport child that the driver hands to the L2TP session, or that a test plays in its
//! place. It answers with the same fixed control fixtures (`SCCRP`, `ICRP`, ZLB ACKs), the
//! same LCP, EAP-TLS and IPCP script and the same disposable authenticator as the review's
//! other LNS scripts.
//!
//! Each stock pppd 2.5.2 behaviour the L2TP spike observed is an opt-in [`Behaviour`]:
//! - an LCP Configure-Request with asyncmap, pcomp and accomp before the plain one;
//! - an EAP-Success with the last response id plus one, also across 255 to 0;
//! - an IPCP Configure-Request with VJ compression before the address;
//! - a CCP Configure-Request before IPCP and an IPV6CP one after it.
//!
//! [`Lns::setup`] blocks, so it runs on a blocking task; the authenticator's callback
//! cannot await. On a paused clock that task also holds the clock still, so no timer of
//! the session fires while the script waits on it. The data phase is async.

use std::convert::Infallible;
use std::net::Ipv4Addr;

use bytes::Bytes;
use rustls::ServerConnection;
use tokio::sync::mpsc::error::TryRecvError;
use vpn_core::EnginePackets;
use vpn_l2tp::{EapTls, Ids};

use super::eap_tls;
use crate::esp::l2tp::{ICRP, IDS, SCCRP, ack};

/// The ids the client must use: the fixtures are addressed to them.
pub(crate) const CLIENT_IDS: Ids = IDS;
/// The address IPCP assigns to the client.
pub(crate) const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
/// The LNS end of the link.
pub(crate) const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// The DNS servers IPCP offers.
pub(crate) const DNS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(198, 51, 100, 53),
    Ipv4Addr::new(198, 51, 100, 54),
];
/// The MRU the LNS requests.
pub(crate) const MRU: usize = 1024;
/// Data header of the client's payloads: the LNS tunnel and session ids of `SCCRP` and
/// `ICRP`.
pub(crate) const SERVER_HEADER: [u8; 6] = [0, 2, 0, 5, 0, 7];
/// Data header of the LNS's payloads: the client's ids.
pub(crate) const CLIENT_HEADER: [u8; 6] = [0, 2, 0x12, 0x34, 0, 0x56];
const MAGIC: [u8; 4] = [1, 2, 3, 4];
/// Real time the setup script waits for each answer of the client.
const SETUP_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const FRAMED_IPV4: [u8; 4] = [255, 3, 0, 0x21];
pub(crate) const LCP: [u8; 4] = [255, 3, 0xc0, 0x21];
/// The client's LCP Configure-Request: MRU 1400 and nothing else.
pub(crate) const CLIENT_LCP: [u8; 12] = [255, 3, 0xc0, 0x21, 1, 1, 0, 8, 1, 4, 0x05, 0x78];
/// Our ZLB ACK numbers once the call is up: `ack(2, 4)` acknowledged the ICCN.
const NS_AFTER_SETUP: u16 = 2;
const NR_AFTER_SETUP: u16 = 4;

/// Control message types (RFC 2661 §3.2).
pub(crate) mod message {
    pub(crate) const SCCRQ: u16 = 1;
    pub(crate) const STOP_CCN: u16 = 4;
    pub(crate) const HELLO: u16 = 6;
    pub(crate) const CDN: u16 = 14;
}

/// stock pppd: mru 1024, asyncmap 0, auth eap, magic, pcomp, accomp.
const STOCK_LCP: [u8; 30] = [
    0xc0, 0x21, 1, 1, 0, 28, 1, 4, 4, 0, 2, 6, 0, 0, 0, 0, 3, 4, 0xc2, 0x27, 5, 6, 1, 2, 3, 4, 7,
    2, 8, 2,
];
const STOCK_LCP_REJECT: [u8; 18] = [
    255, 3, 0xc0, 0x21, 4, 1, 0, 14, 2, 6, 0, 0, 0, 0, 7, 2, 8, 2,
];
/// stock pppd: VJ compression (RFC 1332 §3.2) before the address.
const VJ_IPCP: [u8; 18] = [
    0x80, 0x21, 1, 1, 0, 16, 2, 6, 0, 0x2d, 0x0f, 1, 3, 6, 198, 51, 100, 1,
];
const VJ_REJECT: [u8; 14] = [255, 3, 0x80, 0x21, 4, 1, 0, 10, 2, 6, 0, 0x2d, 0x0f, 1];
pub(crate) const CCP: [u8; 10] = [0x80, 0xfd, 1, 1, 0, 8, 18, 4, 0, 1];
pub(crate) const IPV6CP: [u8; 16] = [0x80, 0x57, 1, 1, 0, 14, 1, 10, 1, 2, 3, 4, 5, 6, 7, 8];

/// Which id the EAP-Success carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SuccessId {
    /// The last response id (RFC 3748 §4.2).
    #[default]
    Last,
    /// The last response id plus one, as pppd sends it.
    Next,
    /// Plus one from a last id of 255, so the Success carries 0.
    Wraps,
}

/// Opt-in stock pppd behaviours. The default is the review's original script.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Behaviour {
    pub(crate) lcp_compression: bool,
    pub(crate) success: SuccessId,
    pub(crate) ipcp_vj: bool,
    pub(crate) ccp_and_ipv6cp: bool,
    /// The LNS's LCP request carries no MRU, so it may receive the default 1500.
    pub(crate) omit_mru: bool,
    /// The LNS answers the client's MRU with a Configure-Nak for this one.
    pub(crate) nak_mru: Option<u16>,
}

impl Behaviour {
    /// Everything the spike saw stock pppd do, with the Success id `success`.
    pub(crate) fn stock_pppd(success: SuccessId) -> Self {
        Self {
            lcp_compression: true,
            success,
            ipcp_vj: true,
            ccp_and_ipv6cp: true,
            omit_mru: false,
            nak_mru: None,
        }
    }
}

/// How far [`Lns::setup_until`] takes the script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stage {
    /// The ICCN is acknowledged; the client's LCP Configure-Request is not read yet.
    Call,
    /// The client sent its EAP identity; TLS has not started.
    Identity,
    /// EAP-Success is sent and the client's first IPCP Configure-Request read.
    Success,
    /// IPCP is complete.
    Done,
}

/// What the LNS saw from the client in the data phase.
#[derive(Debug, Default)]
pub(crate) struct Log {
    /// Control message types, in order, excluding retransmissions and ZLBs.
    pub(crate) control: Vec<u16>,
    /// LCP Echo-Requests.
    pub(crate) echo_requests: usize,
    /// Protocols the client rejected with LCP Protocol-Reject.
    pub(crate) rejected: Vec<[u8; 2]>,
    /// IPv4 packets.
    pub(crate) ipv4: usize,
}

/// The LNS's IPCP Configure-Request for its own address.
pub(crate) fn ipcp_request(id: u8) -> Vec<u8> {
    [&[0x80, 0x21, 1, id, 0, 10, 3, 6][..], &REMOTE.octets()].concat()
}

/// The client's Configure-Ack of [`ipcp_request`], as the LNS receives it.
pub(crate) fn ipcp_ack(id: u8) -> Vec<u8> {
    [
        &[255, 3, 0x80, 0x21, 2, id, 0, 10, 3, 6][..],
        &REMOTE.octets(),
    ]
    .concat()
}

/// The LNS's Configure-Nak of the client's first IPCP request: the lease and DNS.
pub(crate) fn ipcp_nak() -> Vec<u8> {
    let mut nak = vec![0x80, 0x21, 3, 1, 0, 22, 3, 6];
    nak.extend(LOCAL.octets());
    for (kind, server) in [129, 131].into_iter().zip(DNS) {
        nak.extend([kind, 6]);
        nak.extend(server.octets());
    }
    nak
}

/// The type of a control message, `None` for a ZLB or a data payload.
pub(crate) fn control_type(l2tp: &[u8]) -> Option<u16> {
    (l2tp.first()? & 0x80 != 0 && l2tp.len() >= 20)
        .then(|| u16::from_be_bytes([l2tp[18], l2tp[19]]))
}

/// The LNS's two channel ends: payloads to and from the client.
struct Pipe {
    wire: EnginePackets,
    /// The last payload read, for diagnostics.
    last: Vec<u8>,
}

impl Pipe {
    /// The client's next payload. Fails after [`SETUP_WAIT`] of real time: the paused
    /// clock stands still meanwhile, so a client that stopped answering the script would
    /// otherwise hang the test.
    fn read(&mut self) -> Vec<u8> {
        let until = std::time::Instant::now() + SETUP_WAIT;
        loop {
            match self.wire.from_netstack.try_recv() {
                Ok(p) => {
                    self.last = p.to_vec();
                    return self.last.clone();
                }
                Err(TryRecvError::Empty) if std::time::Instant::now() < until => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!(
                    "no answer from the session during setup: {e:?}, after {:?}",
                    self.last
                ),
            }
        }
    }

    fn write(&mut self, l2tp: &[u8]) {
        self.wire
            .to_netstack
            .blocking_send(Bytes::copy_from_slice(l2tp))
            .expect("the session stopped during setup");
    }

    fn ppp(&mut self, msg: &[u8]) {
        self.write(&[CLIENT_HEADER.as_slice(), msg].concat());
    }

    fn reply(&mut self) -> Vec<u8> {
        let p = self.read();
        p.strip_prefix(&SERVER_HEADER)
            .unwrap_or_else(|| panic!("PPP for the call: {p:?}"))
            .to_vec()
    }

    fn rejected(&mut self, protocol: &[u8]) {
        let reply = self.reply();
        assert_eq!(&reply[..5], &[255, 3, 0xc0, 0x21, 8], "{reply:?}");
        assert_eq!(&reply[8..10], &protocol[..2], "{reply:?}");
    }
}

pub(crate) struct Lns {
    pipe: Pipe,
    tls: ServerConnection,
    behaviour: Behaviour,
    ns: u16,
    nr: u16,
    /// Answer the client's LCP Echo-Requests in [`Self::serve`].
    pub(crate) answer_echo: bool,
    pub(crate) log: Log,
}

impl Lns {
    /// An LNS on `wire` and the EAP-TLS identities its authenticator accepts.
    pub(crate) fn new(wire: EnginePackets, behaviour: Behaviour) -> (Self, EapTls) {
        let (auth, tls) = eap_tls::identities(true);
        let lns = Self {
            pipe: Pipe {
                wire,
                last: Vec::new(),
            },
            tls,
            behaviour,
            ns: NS_AFTER_SETUP,
            nr: NR_AFTER_SETUP,
            answer_echo: true,
            log: Log::default(),
        };
        (lns, auth)
    }

    /// Runs `setup` on a blocking task and returns the LNS once IPCP is complete.
    pub(crate) async fn set_up(self) -> Self {
        self.set_up_until(Stage::Done).await
    }

    /// Runs `setup_until(stage)` on a blocking task.
    pub(crate) async fn set_up_until(mut self, stage: Stage) -> Self {
        tokio::task::spawn_blocking(move || {
            self.setup_until(stage);
            self
        })
        .await
        .expect("LNS setup")
    }

    /// The tunnel, the call, LCP, mutual EAP-TLS and IPCP, through the client's link.
    pub(crate) fn setup(&mut self) {
        self.setup_until(Stage::Done);
    }

    /// The script of [`Self::setup`], through `stage`.
    pub(crate) fn setup_until(&mut self, stage: Stage) {
        let b = self.behaviour;
        let pipe = &mut self.pipe;
        for (sent, reply) in [
            (message::SCCRQ, SCCRP),
            (3, &ack(1, 2)[..]),
            (10, ICRP),
            (12, &ack(2, 4)[..]),
        ] {
            let control = pipe.read();
            assert_eq!(control_type(&control), Some(sent), "{control:?}");
            pipe.write(reply);
        }
        if stage == Stage::Call {
            return;
        }
        assert_eq!(pipe.reply(), CLIENT_LCP);
        let mut client_lcp = CLIENT_LCP.to_vec();
        if let Some(mru) = b.nak_mru {
            let [hi, lo] = mru.to_be_bytes();
            pipe.ppp(&[0xc0, 0x21, 3, 1, 0, 8, 1, 4, hi, lo]);
            client_lcp = vec![255, 3, 0xc0, 0x21, 1, 2, 0, 8, 1, 4, hi, lo];
            assert_eq!(pipe.reply(), client_lcp, "the request with the lowered MRU");
        }
        if b.lcp_compression {
            pipe.ppp(&STOCK_LCP);
            assert_eq!(pipe.reply(), STOCK_LCP_REJECT);
        }
        // A nonzero magic; the client requested none.
        let mut request = vec![0xc0, 0x21, 1, 2, 0, 0];
        if !b.omit_mru {
            request.extend([1, 4, 4, 0]);
        }
        request.extend([3, 4, 0xc2, 0x27, 5, 6, 1, 2, 3, 4]);
        request[5] = u8::try_from(request.len() - 2).expect("a short request");
        pipe.ppp(&request);
        assert_eq!(&pipe.reply()[..6], &[255, 3, 0xc0, 0x21, 2, 2]);
        let mut ack = client_lcp[2..].to_vec();
        ack[2] = 2;
        pipe.ppp(&ack);
        pipe.ppp(&[0xc2, 0x27, 1, 1, 0, 5, 1]);
        assert_eq!(&pipe.reply()[9..], b"anonymous");
        if stage == Stage::Identity {
            return;
        }
        let last = (b.success == SuccessId::Wraps).then_some(255);
        let id = eap_tls::handshake_ending_at(&mut self.tls, last, |eap| {
            pipe.ppp(&[&[0xc2, 0x27][..], eap].concat());
            let p = pipe.reply();
            assert_eq!(&p[..6], &[255, 3, 0xc2, 0x27, 2, eap[1]]);
            Ok::<_, Infallible>(p[4..].to_vec())
        })
        .unwrap_or_else(|never| match never {});
        assert!(self.tls.peer_certificates().is_some(), "mutual TLS");
        let success = match b.success {
            SuccessId::Last => id,
            SuccessId::Next | SuccessId::Wraps => id.wrapping_add(1),
        };
        if b.success == SuccessId::Wraps {
            assert_eq!((id, success), (255, 0));
        }
        pipe.ppp(&[0xc2, 0x27, 3, success, 0, 4]);
        assert_eq!(pipe.reply(), vpn_l2tp::Ipcp::with_dns(1).1);
        if stage == Stage::Success {
            return;
        }
        if b.ccp_and_ipv6cp {
            pipe.ppp(&CCP);
            pipe.rejected(&CCP);
        }
        let mut own = 1;
        if b.ipcp_vj {
            pipe.ppp(&VJ_IPCP);
            assert_eq!(pipe.reply(), VJ_REJECT);
            own = 2;
        }
        pipe.ppp(&ipcp_request(own));
        assert_eq!(pipe.reply(), ipcp_ack(own));
        let nak = ipcp_nak();
        pipe.ppp(&nak);
        let mut request = pipe.reply();
        assert_eq!(&request[..6], &[255, 3, 0x80, 0x21, 1, 2]);
        assert_eq!(&request[8..], &nak[6..]);
        request[4] = 2;
        pipe.ppp(&request);
        // The client's link is open: IPV6CP after IPCP reaches the data phase.
        if b.ccp_and_ipv6cp {
            pipe.ppp(&IPV6CP);
            pipe.rejected(&IPV6CP);
        }
    }

    /// The client's next payload, `None` once the session has dropped its channel.
    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        self.pipe
            .wire
            .from_netstack
            .recv()
            .await
            .map(|p| p.to_vec())
    }

    /// The client's next payload if one is already queued.
    pub(crate) fn recv_now(&mut self) -> Option<Vec<u8>> {
        self.pipe
            .wire
            .from_netstack
            .try_recv()
            .ok()
            .map(|p| p.to_vec())
    }

    pub(crate) async fn send(&self, l2tp: &[u8]) {
        // A session that already stopped drops what it was sent.
        let _ = self
            .pipe
            .wire
            .to_netstack
            .send(Bytes::copy_from_slice(l2tp))
            .await;
    }

    /// A ZLB acknowledging everything received so far.
    pub(crate) fn zlb(&self) -> Vec<u8> {
        let mut frame = ack(0, 0).to_vec();
        frame[8..10].copy_from_slice(&self.ns.to_be_bytes());
        frame[10..12].copy_from_slice(&self.nr.to_be_bytes());
        frame
    }

    /// A new Hello from the LNS.
    pub(crate) fn hello(&mut self) -> Vec<u8> {
        self.control(0, message::HELLO, &[])
    }

    /// A new CDN from the LNS, clearing the client's session (RFC 2661 §6.13).
    pub(crate) fn cdn(&mut self) -> Vec<u8> {
        // Result code 3, administrative; the LNS's assigned session id, 7.
        let avps = [0x80, 8, 0, 0, 0, 1, 0, 3, 0x80, 8, 0, 0, 0, 14, 0, 7];
        self.control(0x56, message::CDN, &avps)
    }

    /// A new StopCCN from the LNS, closing the tunnel (RFC 2661 §6.4).
    pub(crate) fn stop_ccn(&mut self) -> Vec<u8> {
        // The LNS's assigned tunnel id, 5; result code 1, general clear.
        let avps = [0x80, 8, 0, 0, 0, 9, 0, 5, 0x80, 8, 0, 0, 0, 1, 0, 1];
        self.control(0, message::STOP_CCN, &avps)
    }

    fn control(&mut self, session: u16, kind: u16, avps: &[u8]) -> Vec<u8> {
        let mut frame = vec![0xc8, 2, 0, 0, 0x12, 0x34];
        frame.extend(session.to_be_bytes());
        frame.extend(self.ns.to_be_bytes());
        frame.extend(self.nr.to_be_bytes());
        frame.extend([0x80, 8, 0, 0, 0, 0]);
        frame.extend(kind.to_be_bytes());
        frame.extend(avps);
        let len = u16::try_from(frame.len()).expect("a short control message");
        frame[2..4].copy_from_slice(&len.to_be_bytes());
        self.ns += 1;
        frame
    }

    /// The Ns the client's next acknowledgement must carry as Nr.
    pub(crate) fn next_ns(&self) -> u16 {
        self.ns
    }

    /// Takes one control message of the client: logs a new one and returns the ZLB
    /// to send for it, new or repeated. `None` for a ZLB of the client.
    pub(crate) fn take_control(&mut self, l2tp: &[u8]) -> Option<Vec<u8>> {
        let kind = control_type(l2tp)?;
        let ns = u16::from_be_bytes([l2tp[8], l2tp[9]]);
        if ns == self.nr {
            self.nr += 1;
            self.log.control.push(kind);
        }
        Some(self.zlb())
    }

    /// An Echo-Reply to the client's Echo-Request `lcp`, if it is one.
    pub(crate) fn echo_reply(lcp: &[u8]) -> Option<Vec<u8>> {
        match *lcp {
            [9, id, 0, 8, 0, 0, 0, 0] => Some([LCP.as_slice(), &[10, id, 0, 8], &MAGIC].concat()),
            _ => None,
        }
    }

    /// `ip` as the client frames it for the LNS.
    pub(crate) fn ipv4_from_client(ip: &[u8]) -> Vec<u8> {
        [SERVER_HEADER.as_slice(), &FRAMED_IPV4, ip].concat()
    }

    /// Wraps `ip` as a PPP IPv4 payload for the client.
    pub(crate) fn ipv4(ip: &[u8]) -> Vec<u8> {
        [CLIENT_HEADER.as_slice(), &FRAMED_IPV4, ip].concat()
    }

    /// Serves the data phase until the client's StopCCN, or until the session drops its
    /// channel: IPv4 to and from `net`, Echo-Replies, ZLBs for control messages. Every
    /// payload must carry the call's ids.
    pub(crate) async fn serve(mut self, mut net: EnginePackets) -> Log {
        loop {
            tokio::select! {
                p = self.recv() => {
                    let Some(p) = p else { break };
                    if p[0] & 0x80 != 0 {
                        assert_eq!(&p[4..6], &SERVER_HEADER[2..4], "control for the tunnel");
                    }
                    if let Some(zlb) = self.take_control(&p) {
                        self.send(&zlb).await;
                        if self.log.control.last() == Some(&message::STOP_CCN) {
                            break;
                        }
                        continue;
                    }
                    if p[0] & 0x80 != 0 {
                        continue;
                    }
                    let ppp = p
                        .strip_prefix(&SERVER_HEADER)
                        .unwrap_or_else(|| panic!("PPP for the call: {p:?}"));
                    if let Some(ip) = ppp.strip_prefix(&FRAMED_IPV4) {
                        self.log.ipv4 += 1;
                        let _ = net.to_netstack.send(Bytes::copy_from_slice(ip)).await;
                    } else if let Some(lcp) = ppp.strip_prefix(&LCP) {
                        if let Some(reply) = Self::echo_reply(lcp) {
                            self.log.echo_requests += 1;
                            if self.answer_echo {
                                self.send(&[CLIENT_HEADER.as_slice(), &reply].concat()).await;
                            }
                        } else if lcp[0] == 8 {
                            self.log.rejected.push([lcp[4], lcp[5]]);
                        } else {
                            panic!("unexpected LCP {lcp:?}");
                        }
                    } else {
                        panic!("unexpected PPP {ppp:?}");
                    }
                }
                Some(ip) = net.from_netstack.recv() => self.send(&Self::ipv4(&ip)).await,
            }
        }
        self.log
    }
}
