//! Fuzz support: gateway bytes through every IKEv1 parser, before and behind the
//! authentication of an ISAKMP SA with fixed keys.

use ring::rand::SystemRandom;
use zeroize::Zeroizing;

use super::phase1::attribute;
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

/// The first byte chooses the mode by its low two bits; the rest is the message or chain.
///
/// 0: a whole unprotected message to a client that sent its offer. Otherwise the second
/// byte is the first payload type of a chain, which the gateway authenticates and encrypts
/// as the answer to our quick mode (1), as its own quick mode request (2) or as an
/// INFORMATIONAL message (3).
pub(crate) fn message(data: &[u8]) {
    let Some((mode, data)) = data.split_first() else {
        return;
    };
    let rng = SystemRandom::new();
    if mode % 4 == 0 {
        let address = |last| SocketAddr::new([192, 0, 2, last].into(), 4500);
        let parties = Parties {
            psk: IkePresharedKey::new("fuzz".into()),
            idi: Identification::new(id_type::IPV4_ADDR, vec![192, 0, 2, 1]),
            gateway_id: GatewayId::Ip(address(2).ip()),
            local: address(1),
            gateway: address(2),
            lifetimes: Lifetimes::default(),
        };
        let mut client = MainMode::new(parties, &rng).expect("random generator");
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
    let sa = sa();
    let seal =
        |exchange, id: u32, iv, prefix: &[&[u8]]| sa.seal(exchange, id, iv, prefix, &payloads).0;
    match mode % 4 {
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
            let payloads = sa
                .open_informational(&header, first, body)
                .expect("authentic");
            let _ = phase1::isakmp_lifetime(&payloads);
            let _ = phase2::refusal(&payloads);
            for delete in wire::all(&payloads, payload::DELETE) {
                let _ = IsakmpSa::deleted(PROTO_ESP, delete);
                let _ = sa.is_deleted_by(delete);
            }
        }
    }
}

/// One usable input or more per mode.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let sa = sa();
    let rng = SystemRandom::new();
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
    let chain = wire::encode_chain(&[
        Raw::new(payload::SA, wire::encode_sa(&selection)),
        Raw::new(payload::VENDOR, phase1::VENDOR_NAT_T),
        Raw::new(payload::VENDOR, phase1::VENDOR_DPD),
    ]);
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
    out
}
