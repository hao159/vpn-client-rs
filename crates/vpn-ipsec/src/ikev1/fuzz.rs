//! Fuzz support: gateway bytes through every IKEv1 parser, before and behind the
//! authentication of an ISAKMP SA with fixed keys.

use ring::rand::SystemRandom;
use zeroize::Zeroizing;

use super::dh::{Group, Share};
use super::phase1::{Iv, attribute};
use super::phase2::Accepted;
use super::wire::{Header, Proposal, Raw, Transform};
use super::*;
use crate::config::IkePresharedKey;
use crate::keys::Prf;

fn flow() -> Flow {
    Flow {
        local: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), L2TP_PORT),
        remote: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), L2TP_PORT),
        nat: Nat::default(),
    }
}

fn sa() -> IsakmpSa {
    IsakmpSa {
        cookie_i: [1; 8],
        cookie_r: [2; 8],
        prf: Prf::HmacSha256,
        skeyid_d: Zeroizing::new(vec![3; 32]),
        skeyid_a: Zeroizing::new(vec![4; 32]),
        encryption_key: Zeroizing::new(vec![5; 32]),
        phase1_iv: [6; 16],
        dpd: true,
        nat: Nat::default(),
        lifetime: Duration::from_secs(3600),
    }
}

/// The first byte chooses the mode, modulo 6; the rest is the message or chain.
///
/// 0: a whole unprotected message to a client that sent its offer. Otherwise the second
/// byte is the first payload type of a chain. The gateway authenticates and encrypts it as
/// the answer to our quick mode (1), as its own quick mode request (2) or as an
/// INFORMATIONAL message (3); sends it as its key exchange message (4); or encrypts it as
/// its identity message, each HASH payload in it replaced by its proof of the key (5).
pub(crate) fn message(data: &[u8]) {
    let Some((mode, data)) = data.split_first() else {
        return;
    };
    let rng = SystemRandom::new();
    let mode = mode % 6;
    if mode == 0 {
        let mut client = main_mode_client(&rng);
        // The cookie is random; the message gets it, so that it reaches the parsers.
        let mut data = data.to_vec();
        if let Some(cookie) = data.first_chunk_mut::<8>() {
            cookie.copy_from_slice(&client.request()[..8]);
        }
        let _ = client.on_message(&data, &rng);
        return;
    }
    let Some((payloads, _)) = data
        .split_first()
        .and_then(|(first, chain)| wire::decode_chain(*first, chain).ok())
    else {
        return;
    };
    if mode >= 4 {
        main_mode_answer(mode == 4, payloads, &rng);
        return;
    }
    let sa = sa();
    let seal =
        |exchange, id: u32, iv, prefix: &[&[u8]]| sa.seal(exchange, id, iv, prefix, &payloads).0;
    match mode {
        1 => {
            let offer =
                Offer::new(&sa, flow(), Lifetimes::default().esp, &rng).expect("random generator");
            let (iv, ni) = offer.expectation();
            let id = offer.message_id;
            let message = seal(exchange::QUICK, id, iv, &[&id.to_be_bytes(), ni]);
            let (_, first, body) = wire::decode(&message).expect("our own");
            let _ = offer.on_message(&sa, first, body);
        }
        2 => {
            let message = seal(exchange::QUICK, 9, &sa.iv(9), &[&9u32.to_be_bytes()]);
            let (_, first, body) = wire::decode(&message).expect("our own");
            let _ = Accepted::new(&sa, flow(), 9, (first, body), &rng);
        }
        _ => {
            let message = seal(
                exchange::INFORMATIONAL,
                9,
                &sa.iv(9),
                &[&9u32.to_be_bytes()],
            );
            let (header, first, body) = wire::decode(&message).expect("our own");
            let Some(payloads) = sa.open_informational(&header, first, body) else {
                // The HASH in front makes one payload more than a message may have.
                assert_eq!(payloads.len(), wire::MAX_ITEMS, "authentic, yet refused");
                return;
            };
            let _ = phase1::isakmp_lifetime(&payloads);
            let _ = phase2::refusal(&payloads);
            for delete in wire::all(&payloads, payload::DELETE) {
                let _ = IsakmpSa::deleted(PROTO_ESP, delete);
                let _ = sa.is_deleted_by(delete);
            }
        }
    }
}

const FUZZ_PSK: &str = "fuzz";
const COOKIE_R: [u8; 8] = [2; 8];

fn main_mode_client(rng: &SystemRandom) -> MainMode {
    let address = |last| SocketAddr::new([192, 0, 2, last].into(), 4500);
    let parties = Parties {
        psk: IkePresharedKey::new(FUZZ_PSK.into()),
        idi: Identification::new(id_type::IPV4_ADDR, vec![192, 0, 2, 1]),
        gateway_id: GatewayId::Ip(address(2).ip()),
        local: address(1),
        gateway: address(2),
        lifetimes: Lifetimes::default(),
    };
    MainMode::new(parties, rng).expect("random generator")
}

fn main_mode_header(client: &MainMode, encrypted: bool) -> Header {
    Header {
        cookie_i: *client.request().first_chunk().expect("a header"),
        cookie_r: COOKIE_R,
        exchange: exchange::MAIN,
        encrypted,
        message_id: 0,
    }
}

fn plain(header: &Header, payloads: &[Raw]) -> Vec<u8> {
    let first = payloads.first().map_or(0, |p| p.kind);
    wire::encode(header, first, &wire::encode_chain(payloads))
}

/// Feeds `payloads` to a client that waits for the key exchange message or, once that has
/// been answered properly, for the identity message.
fn main_mode_answer(key_exchange: bool, mut payloads: Vec<Raw>, rng: &SystemRandom) {
    let mut client = main_mode_client(rng);
    let (_, first, body) = wire::decode(client.request()).expect("our own");
    let (offer, _) = wire::decode_chain(first, body).expect("our own");
    let sa_body = wire::only(&offer, payload::SA).expect("an offer").to_vec();
    let header = main_mode_header(&client, false);
    let step = client.on_message(&plain(&header, &selection()), rng);
    assert!(matches!(step, Step::Send), "the selection is usable");
    if key_exchange {
        let _ = client.on_message(&plain(&header, &payloads), rng);
        return;
    }
    let (_, first, body) = wire::decode(client.request()).expect("our own");
    let (theirs, _) = wire::decode_chain(first, body).expect("our own");
    let gxi = wire::only(&theirs, payload::KE).expect("a public value");
    let ni = wire::only(&theirs, payload::NONCE).expect("a nonce");
    let share = Share::generate(Group::Ecp256, rng).expect("random generator");
    let gxr = share.public_value().to_vec();
    let shared = share.agree(gxi).expect("the client's public value");
    let nr = [7; 20];
    let answer = [
        Raw::new(payload::KE, &gxr[..]),
        Raw::new(payload::NONCE, nr),
        Raw::new(payload::NAT_D, [0; 32]),
    ];
    let step = client.on_message(&plain(&header, &answer), rng);
    assert!(matches!(step, Step::Send), "the key exchange is usable");

    // RFC 2409 §5, from the gateway's side.
    let prf = Prf::HmacSha256;
    let (ci, cr) = (header.cookie_i, COOKIE_R);
    let skeyid = prf.prf(FUZZ_PSK.as_bytes(), &[ni, &nr].concat());
    let key = |previous: &[u8], n: u8| {
        let input = [previous, &shared, &ci, &cr, &[n]].concat();
        prf.prf(&skeyid, &input)
    };
    let d = key(&[], 0);
    let a = key(&d, 1);
    let e = key(&a, 2);
    // The IV is the last block of the client's own identity message.
    let iv: Iv = *client.request().last_chunk().expect("an encrypted message");
    let id = wire::only(&payloads, payload::ID)
        .unwrap_or_default()
        .to_vec();
    let proof = prf.prf(&skeyid, &[&gxr[..], gxi, &cr, &ci, &sa_body, &id].concat());
    for p in payloads.iter_mut().filter(|p| p.kind == payload::HASH) {
        p.body = proof.to_vec();
    }
    if payloads.is_empty() {
        return;
    }
    let header = main_mode_header(&client, true);
    let (message, _) = phase1::encrypt(&e, &iv, &header, &payloads);
    if let Step::Done(sa) = client.on_message(&message, rng) {
        assert_eq!(sa.skeyid_d, d, "both sides derived the same keys");
    }
}

/// The gateway's choice from our offer, with what we require it to support.
fn selection() -> [Raw; 3] {
    let selection = Proposal {
        number: 1,
        protocol: 1,
        spi: vec![],
        transforms: vec![Transform {
            number: 1,
            id: 1,
            attributes: vec![
                (attribute::ENCRYPTION, 7),
                (attribute::KEY_LENGTH, 256),
                (attribute::HASH, 4),
                (attribute::GROUP, 19),
                (attribute::AUTHENTICATION, 1),
                (attribute::LIFE_TYPE, 1),
                (attribute::LIFE_DURATION, 3600),
            ],
        }],
    };
    [
        Raw::new(payload::SA, wire::encode_sa(&selection)),
        Raw::new(payload::VENDOR, phase1::VENDOR_NAT_T),
        Raw::new(payload::VENDOR, phase1::VENDOR_DPD),
    ]
}

/// One usable input or more per mode.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let sa = sa();
    let rng = SystemRandom::new();
    let chain = wire::encode_chain(&selection());
    let header = Header {
        cookie_i: [0; 8],
        cookie_r: [2; 8],
        exchange: exchange::MAIN,
        encrypted: false,
        message_id: 0,
    };
    let mut out = vec![[vec![0], wire::encode(&header, payload::SA, &chain)].concat()];
    let mut protected = |mode: u8, payloads: &[Raw]| {
        out.push([&[mode, payloads[0].kind][..], &wire::encode_chain(payloads)].concat());
    };
    // The gateway sees the flow from its own side.
    let Flow { local, remote, nat } = flow();
    let mirrored = Flow {
        local: remote,
        remote: local,
        nat,
    };
    let theirs =
        Offer::new(&sa, mirrored, Lifetimes::default().esp, &rng).expect("random generator");
    let (_, first, body) = wire::decode(theirs.request()).expect("our own");
    let request = sa.open(first, body, &sa.iv(theirs.message_id));
    protected(2, &request.expect("our own").payloads);
    let ours = Offer::new(&sa, flow(), Lifetimes::default().esp, &rng).expect("random generator");
    let (_, first, body) = wire::decode(ours.request()).expect("our own");
    let accepted = Accepted::new(&sa, mirrored, ours.message_id, (first, body), &rng);
    if let Ok(Some(Ok(accepted))) = accepted {
        let (_, first, body) = wire::decode(&accepted.reply).expect("our own");
        let (iv, _) = ours.expectation();
        protected(1, &sa.open(first, body, iv).expect("our own").payloads);
    }
    protected(
        3,
        &[
            sa.notify(phase1::notify::R_U_THERE, &[0, 0, 0, 1]),
            sa.notify(
                phase1::notify::RESPONDER_LIFETIME,
                &[0x80, 11, 0, 1, 0x80, 12, 1, 0],
            ),
            sa.delete(None),
            sa.delete(Some([1, 2, 3, 4])),
        ],
    );
    let share = Share::generate(Group::Ecp256, &rng).expect("random generator");
    protected(
        4,
        &[
            Raw::new(payload::KE, share.public_value()),
            Raw::new(payload::NONCE, [7; 20]),
            Raw::new(payload::NAT_D, [0; 32]),
            Raw::new(payload::NAT_D, [1; 32]),
        ],
    );
    let lifetime = [0x80, 11, 0, 1, 0x80, 12, 1, 0];
    protected(
        5,
        &[
            Raw::new(payload::ID, [id_type::IPV4_ADDR, 0, 0, 0, 192, 0, 2, 2]),
            Raw::new(payload::HASH, [0; 32]),
            sa.notify(phase1::notify::RESPONDER_LIFETIME, &lifetime),
        ],
    );
    out
}

#[cfg(test)]
#[test]
fn a_message_with_too_many_payloads_is_refused() {
    for count in [wire::MAX_ITEMS - 1, wire::MAX_ITEMS, wire::MAX_ITEMS + 1] {
        let chain = wire::encode_chain(&vec![Raw::new(payload::DELETE, [0; 8]); count]);
        message(&[&[3, payload::DELETE][..], &chain].concat());
    }
}
