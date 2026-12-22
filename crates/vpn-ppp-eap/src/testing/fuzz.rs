//! Fuzz entry points. Each takes arbitrary bytes and drives the EAP-TLS peer through the
//! code path a PPP link runs on authenticator input; results are discarded, and the
//! oracle is that nothing panics and time and memory stay bounded.
//!
//! The input is a sequence of records: a big-endian `u16` length, then that many bytes
//! (fewer at the end of the input). Each record is one EAP packet without the PPP
//! protocol field. The client credentials are fixed for the process, but rustls still
//! draws its own client random and key share, so an input that only fails deep inside
//! the TLS handshake may need a few runs to reproduce.

use std::sync::OnceLock;

use rustls::ServerConnection;

use super::{credentials, server};
use crate::{Action, ChapAction, ChapCredentials, ChapPeer, Peer, PeerFactory};

/// The EAP-TLS fragment size the seed authenticator uses, smaller than the peer's own,
/// so a server flight arrives in several length-flagged fragments.
const SEED_FRAGMENT: usize = 113;

fn records(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = data;
    std::iter::from_fn(move || {
        let (len, tail) = rest.split_first_chunk::<2>()?;
        let n = usize::from(u16::from_be_bytes(*len)).min(tail.len());
        let (record, next) = tail.split_at(n);
        rest = next;
        Some(record)
    })
}

fn factory() -> &'static PeerFactory {
    static FACTORY: OnceLock<PeerFactory> = OnceLock::new();
    FACTORY.get_or_init(|| PeerFactory::new(credentials()).expect("valid test credentials"))
}

/// EAP requests from the authenticator to a fresh peer: identity, start, fragment
/// reassembly and acknowledgements, the TLS records inside, and the final success. The
/// peer is discarded at its first error, as the links do.
pub fn ppp_eap_tls(data: &[u8]) {
    let mut peer = factory()
        .start()
        .expect("a fresh peer from valid credentials");
    for request in records(data) {
        match peer.step(request) {
            Ok(Action::Reply(_)) => {}
            Ok(Action::Authenticated(_)) | Err(_) => return,
        }
    }
}

/// CHAP packets of the authenticator to an MS-CHAPv2 peer with the RFC 2759 §9.2 user,
/// password and peer challenge, so the success packet of that example is accepted. The
/// peer is discarded at its first error, as the links do.
pub fn ppp_chap(data: &[u8]) {
    static CREDENTIALS: OnceLock<ChapCredentials> = OnceLock::new();
    let credentials = CREDENTIALS.get_or_init(|| {
        ChapCredentials::new("User".into(), &"clientPass".to_owned().into())
            .expect("the example's credentials")
    });
    let mut peer = ChapPeer::new(credentials.clone());
    for packet in records(data) {
        match peer.step_with(packet, b"!@#$%^&*()_+:3|~") {
            Ok(ChapAction::Reply(_)) => {}
            Ok(ChapAction::Authenticated(_)) | Err(_) => return,
        }
    }
}

/// The RFC 2759 §9.2 exchange with a repeated challenge, a refusal, a wrong authenticator
/// and a second challenge.
fn chap_seeds() -> Vec<Vec<u8>> {
    let packet = |code: u8, id: u8, body: &[u8]| {
        let len = u16::try_from(4 + body.len()).expect("a short packet");
        [&[code, id][..], &len.to_be_bytes(), body].concat()
    };
    let challenge = |id| {
        let value = [
            0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26,
            0x26, 0x28,
        ];
        packet(1, id, &[&[16][..], &value, b"router"].concat())
    };
    let success = |id| {
        packet(
            3,
            id,
            b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome",
        )
    };
    vec![
        framed(&[challenge(7), challenge(7), success(7)]),
        framed(&[challenge(7), packet(4, 7, b"E=691 R=0 C=0 V=3 M=no")]),
        framed(&[challenge(7), success(8)]),
        framed(&[challenge(7), packet(3, 7, &[b'0'; 44])]),
        framed(&[challenge(7), challenge(8)]),
        framed(&[success(1)]),
    ]
}

fn record(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).expect("a seed record fits a u16 length");
    [&len.to_be_bytes()[..], bytes].concat()
}

fn framed<B: AsRef<[u8]>>(items: &[B]) -> Vec<u8> {
    items
        .iter()
        .flat_map(|item| record(item.as_ref()))
        .collect()
}

/// An EAP-TLS request: flags, the optional total length, then `data`.
pub(crate) fn tls_request(id: u8, flags: u8, total: Option<u32>, data: &[u8]) -> Vec<u8> {
    let mut request = vec![1, id, 0, 0, 13, flags];
    if let Some(total) = total {
        request.extend_from_slice(&total.to_be_bytes());
    }
    request.extend_from_slice(data);
    let len = u16::try_from(request.len()).expect("a seed request fits a u16 length");
    request[2..4].copy_from_slice(&len.to_be_bytes());
    request
}

fn reply(peer: &mut Peer, request: &[u8]) -> Vec<u8> {
    match peer
        .step(request)
        .expect("the peer accepts the seed request")
    {
        Action::Reply(reply) => reply,
        Action::Authenticated(_) => panic!("the seed exchange ends before success"),
    }
}

/// Drives a real peer against a real authentication server through the server's first
/// flight and returns every request the authenticator sent.
fn server_flight_exchange() -> Vec<Vec<u8>> {
    let mut peer = factory().start().expect("a fresh peer");
    let mut tls: ServerConnection = server();
    let mut requests = Vec::new();
    let mut send = |peer: &mut Peer, request: Vec<u8>| {
        let answer = reply(peer, &request);
        requests.push(request);
        answer
    };
    send(&mut peer, vec![1, 1, 0, 5, 1]);
    let mut id = 2;
    let mut answer = send(&mut peer, vec![1, id, 0, 6, 13, 0x20]);
    let mut flight = Vec::new();
    loop {
        let offset = if answer[5] & 0x80 != 0 { 10 } else { 6 };
        flight.extend_from_slice(&answer[offset..]);
        if answer[5] & 0x40 == 0 {
            break;
        }
        id += 1;
        answer = send(&mut peer, vec![1, id, 0, 6, 13, 0]);
    }
    let mut input = flight.as_slice();
    while !input.is_empty() {
        tls.read_tls(&mut input)
            .expect("server reads the client flight");
        tls.process_new_packets()
            .expect("server accepts the client flight");
    }
    let mut outgoing = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut outgoing)
            .expect("server writes its flight");
    }
    let parts = outgoing.chunks(SEED_FRAGMENT).count();
    let flight_len = u32::try_from(outgoing.len()).expect("a server flight fits a u32 length");
    for (n, part) in outgoing.chunks(SEED_FRAGMENT).enumerate() {
        id += 1;
        let more = n + 1 < parts;
        let flags = if more { 0x40 } else { 0 } | if n == 0 && more { 0x80 } else { 0 };
        let total = (n == 0 && more).then_some(flight_len);
        send(&mut peer, tls_request(id, flags, total, part));
    }
    requests
}

/// Seed inputs per target: a real exchange with an in-process authentication server, and
/// hand-built framing cases from the fragmentation rules the peer enforces.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let identity = vec![1, 1, 0, 5, 1];
    let start = vec![1, 2, 0, 6, 13, 0x20];
    let exchange = server_flight_exchange();
    let inputs = vec![
        framed(&exchange),
        framed(&exchange[..2]),
        framed(&[
            identity.clone(),
            start.clone(),
            tls_request(3, 0, None, &[0x16, 3, 3, 0, 4, 2, 0, 0, 0]),
        ]),
        framed(&[
            start.clone(),
            tls_request(3, 0xc0, Some(12), &[0x16, 3, 3, 0, 7]),
            tls_request(4, 0x40, None, &[2, 0, 0, 3]),
            tls_request(5, 0, None, &[1, 2, 3]),
        ]),
        framed(&[identity, start.clone(), vec![3, 2, 0, 4]]),
        framed(&[start, tls_request(3, 0x80, Some(70_000), &[0x16])]),
    ];
    inputs
        .into_iter()
        .map(|input| ("ppp_eap_tls", input))
        .chain(chap_seeds().into_iter().map(|input| ("ppp_chap", input)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adversarial() -> Vec<Vec<u8>> {
        vec![
            Vec::new(),
            vec![0],
            vec![0xff; 64],
            framed(&[vec![1, 1, 0, 6, 13, 0x20], vec![1, 2, 0, 6, 13, 0x20]]),
            framed(&[
                vec![1, 1, 0, 6, 13, 0x20],
                vec![1, 2, 0, 10, 13, 0xc0, 0, 0, 0, 0],
            ]),
        ]
    }

    #[test]
    fn both_entries_survive_seeds_and_junk() {
        for (target, entry) in [
            ("ppp_eap_tls", ppp_eap_tls as fn(&[u8])),
            ("ppp_chap", ppp_chap),
        ] {
            let seeds = seeds().into_iter().filter(|(name, _)| *name == target);
            let seeds: Vec<Vec<u8>> = seeds.map(|(_, input)| input).collect();
            assert!(seeds.len() >= 5);
            for input in seeds.iter().chain(&adversarial()) {
                entry(input);
            }
        }
    }

    #[test]
    fn seed_exchange_fragments_the_server_flight_with_a_total_length() {
        let exchange = server_flight_exchange();
        assert!(exchange.len() > 3, "identity, start and several fragments");
        let first = &exchange[2];
        assert_eq!(first[5], 0xc0, "the first fragment carries L and M");
        assert_eq!(
            exchange.last().unwrap()[5],
            0,
            "the last fragment ends the flight"
        );
    }

    #[test]
    fn records_split_on_length_prefixes_and_stop_at_the_end() {
        let input = [0, 2, 7, 8, 0, 0, 0, 5, 9];
        let got: Vec<&[u8]> = records(&input).collect();
        assert_eq!(got, [&[7u8, 8][..], &[], &[9]]);
    }
}
