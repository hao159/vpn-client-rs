//! Policy tests against an in-process rustls authentication server.

use std::io::{Error, ErrorKind, Result, Write};

use rustls::version::{TLS12, TLS13};
use rustls::{ProtocolVersion, ServerConnection};
use zeroize::Zeroizing;

use crate::testing::fuzz::tls_request;
use crate::testing::{Rogue, credentials, rogue_server, server, server_crl, server_with};
use crate::{Action, EapTlsPolicy, L, M, Peer, PeerFactory, START, TLS12_SUITES, TYPE};

/// The tolerances the L2TP path enables for stock pppd.
const L2TP: EapTlsPolicy = EapTlsPolicy {
    allow_tls12: true,
    success_id_plus_one: true,
};

/// Smaller than the peer's own fragments, so server flights arrive in several pieces.
const FRAGMENT: usize = 113;

fn peer(policy: EapTlsPolicy) -> Peer {
    PeerFactory::with_policy(credentials(), policy)
        .and_then(|factory| factory.start())
        .expect("a fresh peer from valid credentials")
}

fn answer(peer: &mut Peer, request: &[u8]) -> Result<Vec<u8>> {
    match peer.step(request)? {
        Action::Reply(reply) => Ok(reply),
        Action::Authenticated(_) => Err(Error::other("authenticated before EAP-Success")),
    }
}

fn success(peer: &mut Peer, id: u8) -> Result<Zeroizing<[u8; 32]>> {
    match peer.step(&[3, id, 0, 4])? {
        Action::Authenticated(msk) => {
            let mut key = Zeroizing::new([0; 32]);
            key.copy_from_slice(&msk[..32]);
            Ok(key)
        }
        Action::Reply(_) => Err(Error::other("EAP-Success answered with a reply")),
    }
}

/// The error kind of a refused EAP-Success, or `None` if it was accepted. The key
/// itself is never formatted.
fn refused(peer: &mut Peer, id: u8) -> Option<ErrorKind> {
    success(peer, id).err().map(|err| err.kind())
}

/// A scripted EAP-TLS authenticator. Server-side TLS failures surface as
/// `ErrorKind::Other`; the peer's own refusals keep their `InvalidData` kind.
struct Authenticator {
    tls: ServerConnection,
    id: u8,
    protected_success: bool,
}

impl Authenticator {
    fn new(tls: ServerConnection, first_id: u8, protected_success: bool) -> Self {
        Self {
            tls,
            id: first_id.wrapping_sub(1),
            protected_success,
        }
    }

    fn next(&mut self) -> u8 {
        self.id = self.id.wrapping_add(1);
        self.id
    }

    /// Identity and EAP-TLS Start; returns the first fragment of the peer's first flight.
    fn open(&mut self, peer: &mut Peer) -> Result<Vec<u8>> {
        let id = self.next();
        answer(peer, &[1, id, 0, 5, 1])?;
        let id = self.next();
        answer(peer, &[1, id, 0, 6, TYPE, START])
    }

    /// Reassembles the peer's flight, hands it to the server and delivers the server's
    /// answer. Returns the peer's reply to it, or `None` once either side has nothing
    /// more to send.
    fn round(&mut self, peer: &mut Peer, mut reply: Vec<u8>) -> Result<Option<Vec<u8>>> {
        let mut flight = Vec::new();
        loop {
            let offset = if reply[5] & L != 0 { 10 } else { 6 };
            flight.extend_from_slice(&reply[offset..]);
            if reply[5] & M == 0 {
                break;
            }
            let id = self.next();
            reply = answer(peer, &[1, id, 0, 6, TYPE, 0])?;
        }
        if flight.is_empty() {
            return Ok(None);
        }
        let mut input = flight.as_slice();
        while !input.is_empty() {
            self.tls.read_tls(&mut input)?;
            self.tls.process_new_packets().map_err(Error::other)?;
        }
        if self.protected_success && !self.tls.is_handshaking() {
            self.tls.writer().write_all(&[0])?;
            self.protected_success = false;
        }
        let mut outgoing = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut outgoing)?;
        }
        if outgoing.is_empty() {
            return Ok(None);
        }
        let parts = outgoing.chunks(FRAGMENT).count();
        let total = u32::try_from(outgoing.len()).expect("a server flight fits a u32 length");
        for (n, part) in outgoing.chunks(FRAGMENT).enumerate() {
            let more = n + 1 < parts;
            let flags = if more { M } else { 0 } | if n == 0 && more { L } else { 0 };
            let id = self.next();
            reply = answer(
                peer,
                &tls_request(id, flags, (n == 0 && more).then_some(total), part),
            )?;
        }
        Ok(Some(reply))
    }

    /// Runs the whole TLS exchange and returns the last request id the peer answered.
    fn handshake(&mut self, peer: &mut Peer) -> Result<u8> {
        let mut reply = self.open(peer)?;
        while let Some(next) = self.round(peer, reply)? {
            reply = next;
        }
        Ok(self.id)
    }

    /// The first 32 bytes of the MSK the server derives under `label` and `context`.
    fn key(&self, label: &[u8], context: Option<&[u8]>) -> [u8; 32] {
        let mut material = [0; 128];
        self.tls
            .export_keying_material(&mut material[..], label, context)
            .expect("the server exports keying material");
        let mut key = [0; 32];
        key.copy_from_slice(&material[..32]);
        key
    }
}

fn is_tls13(version: &rustls::SupportedProtocolVersion) -> bool {
    version.version == ProtocolVersion::TLSv1_3
}

fn tls13_key(server: &Authenticator) -> [u8; 32] {
    server.key(b"EXPORTER_EAP_TLS_Key_Material", Some(&[TYPE]))
}

fn tls12_key(server: &Authenticator) -> [u8; 32] {
    server.key(b"client EAP encryption", None)
}

/// A completed mutual handshake whose last answered request has id `last`. The number of
/// requests depends on flight sizes, so the start id is corrected until it lands.
fn handshake_ending_at(
    policy: EapTlsPolicy,
    version: &'static rustls::SupportedProtocolVersion,
    last: u8,
) -> (Peer, Authenticator) {
    let mut first = 1u8;
    for _ in 0..8 {
        let mut client = peer(policy);
        let mut server = Authenticator::new(server_with(version, true), first, is_tls13(version));
        let end = server
            .handshake(&mut client)
            .expect("a mutual handshake completes");
        if end == last {
            return (client, server);
        }
        first = first.wrapping_add(last.wrapping_sub(end));
    }
    panic!("no start id made the handshake end at id {last}");
}

/// The outcome of a handshake that checks `gateway` against `connection`.
fn handshake_with(gateway: crate::Gateway, connection: ServerConnection) -> Result<u8> {
    let mut auth = credentials();
    auth.server = gateway;
    let mut client = Peer::new(auth)?;
    Authenticator::new(connection, 1, true).handshake(&mut client)
}

#[test]
fn supplied_revocation_lists_are_enforced() {
    let trusted = || credentials().server;
    let with = |crls: Vec<_>| trusted().with_crls(crls).unwrap();
    let refusal = |gateway, connection| {
        let error = handshake_with(gateway, connection).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        error.to_string()
    };
    handshake_with(with(vec![]), server()).unwrap();
    handshake_with(with(vec![server_crl(false, 5)]), server()).unwrap();
    let revoked = refusal(with(vec![server_crl(true, 5)]), server());
    assert!(revoked.contains("Revoked"), "{revoked}");
    let stale = refusal(with(vec![server_crl(false, -1)]), server());
    assert!(stale.contains("revocation list expired"), "{stale}");
    // Added one by one, as with all at once.
    let both = with(vec![server_crl(false, 3)])
        .with_crls([server_crl(true, 5)])
        .unwrap();
    assert!(refusal(both, server()).contains("Revoked"));

    let mut foreign = trusted();
    let other = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "another issuer");
    let list = vpn_trust::testing::crl(&rcgen::Issuer::new(params, other), &[], 5);
    foreign = foreign.with_crls([list.into()]).unwrap();
    let unknown = refusal(foreign, server());
    assert!(unknown.contains("UnknownRevocationStatus"), "{unknown}");

    let name = refusal(
        with(vec![server_crl(false, 5)]),
        rogue_server(Rogue::OtherName),
    );
    assert!(name.contains("not valid for name"), "{name}");
}

#[test]
fn an_unusable_revocation_list_or_an_expired_ca_is_refused() {
    let good = server_crl(false, 5);
    for bad in [&[][..], b"text", &good[..good.len() - 1]] {
        let refused = credentials().server.with_crls([bad.to_vec().into()]);
        let error = refused.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains("revocation list"), "{error}");
    }
    // Bytes behind the CA certificate that are no list.
    let mut auth = credentials();
    auth.server.ca = [&auth.server.ca[..], b"text"].concat().into();
    assert!(PeerFactory::new(auth).is_err());

    let mut expired = credentials().server;
    expired.ca = vpn_trust::testing::expired_ca().der().clone();
    let error = handshake_with(expired, server()).unwrap_err();
    assert!(
        error.to_string().contains("CA certificate has expired"),
        "{error}"
    );
}

#[test]
fn default_policy_rejects_success_id_plus_one() {
    let (mut client, server) = handshake_ending_at(EapTlsPolicy::default(), &TLS13, 40);
    assert_eq!(refused(&mut client, 41), Some(ErrorKind::InvalidData));
    let key = success(&mut client, 40).expect("the last response id is still accepted");
    assert_eq!(*key, tls13_key(&server));
}

#[test]
fn l2tp_policy_accepts_success_id_plus_one_after_mutual_tls() {
    for (version, last) in [(&TLS13, 40), (&TLS12, 40), (&TLS13, 255), (&TLS12, 255)] {
        let (mut client, server) = handshake_ending_at(L2TP, version, last);
        // Includes 255 followed by 0.
        let key = success(&mut client, last.wrapping_add(1))
            .expect("the incremented Success id is accepted after mutual TLS");
        let expected = if is_tls13(version) {
            tls13_key(&server)
        } else {
            tls12_key(&server)
        };
        assert_eq!(*key, expected);
    }
}

#[test]
fn l2tp_policy_rejects_success_id_plus_two() {
    for version in [&TLS13, &TLS12] {
        for last in [40u8, 254, 255] {
            let (mut client, _) = handshake_ending_at(L2TP, version, last);
            for id in [last.wrapping_add(2), last.wrapping_sub(1), last ^ 0x80] {
                assert_eq!(refused(&mut client, id), Some(ErrorKind::InvalidData));
            }
        }
    }
}

#[test]
fn l2tp_policy_rejects_success_before_tls_completes() {
    for offset in [0, 1] {
        // The ClientHello is outstanding.
        let mut client = peer(L2TP);
        let mut server = Authenticator::new(server_with(&TLS12, true), 1, false);
        server.open(&mut client).expect("the peer starts TLS");
        let last = server.id;
        assert_eq!(
            refused(&mut client, last.wrapping_add(offset)),
            Some(ErrorKind::InvalidData)
        );

        // The peer has sent its certificate, but not seen the server's Finished.
        let mut client = peer(L2TP);
        let mut server = Authenticator::new(server_with(&TLS12, true), 1, false);
        let first = server.open(&mut client).expect("the peer starts TLS");
        server
            .round(&mut client, first)
            .expect("the server's first flight is answered");
        assert!(client.tls.is_handshaking());
        assert!(
            client
                .resolver
                .selected
                .load(std::sync::atomic::Ordering::Relaxed)
        );
        let last = server.id;
        assert_eq!(
            refused(&mut client, last.wrapping_add(offset)),
            Some(ErrorKind::InvalidData)
        );
    }
}

#[test]
fn default_policy_refuses_tls12() {
    let mut client = peer(EapTlsPolicy::default());
    let mut server = Authenticator::new(server_with(&TLS12, true), 1, false);
    let err = server
        .handshake(&mut client)
        .expect_err("no common TLS version");
    assert_eq!(
        err.kind(),
        ErrorKind::Other,
        "the TLS 1.2 server refuses the ClientHello: {err}"
    );
    assert!(server.tls.protocol_version().is_none());
}

#[test]
fn l2tp_policy_negotiates_tls12_without_protected_success() {
    let mut client = peer(L2TP);
    let mut server = Authenticator::new(server_with(&TLS12, true), 1, false);
    let last = server
        .handshake(&mut client)
        .expect("TLS 1.2 completes without a protected success indication");
    assert_eq!(
        client.tls.protocol_version(),
        Some(ProtocolVersion::TLSv1_2)
    );
    let suite = client
        .tls
        .negotiated_cipher_suite()
        .expect("a negotiated suite")
        .suite();
    assert!(TLS12_SUITES.contains(&suite), "{suite:?}");
    assert!(
        server
            .tls
            .peer_certificates()
            .is_some_and(|c| !c.is_empty())
    );
    let key = success(&mut client, last).expect("EAP-Success with the last response id");
    assert_eq!(*key, tls12_key(&server));
    assert_ne!(*key, tls13_key(&server));
}

#[test]
fn tls13_without_protected_success_is_rejected_under_any_policy() {
    for policy in [EapTlsPolicy::default(), L2TP] {
        for offset in [0, 1] {
            let mut client = peer(policy);
            let mut server = Authenticator::new(server_with(&TLS13, true), 1, false);
            let last = server
                .handshake(&mut client)
                .expect("the server sends nothing after the client's Finished");
            assert!(!client.tls.is_handshaking());
            assert_eq!(
                client.tls.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                refused(&mut client, last.wrapping_add(offset)),
                Some(ErrorKind::InvalidData),
                "{policy:?}, last + {offset}"
            );
        }
    }
}

#[test]
fn l2tp_policy_rejects_tls12_server_without_client_certificate_request() {
    let mut client = peer(L2TP);
    let mut server = Authenticator::new(server_with(&TLS12, false), 1, false);
    let err = server
        .handshake(&mut client)
        .expect_err("a TLS 1.2 handshake without a client certificate is refused");
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
    assert!(
        !server.tls.is_handshaking(),
        "refused only at the server's Finished"
    );
    assert!(
        !client
            .resolver
            .selected
            .load(std::sync::atomic::Ordering::Relaxed)
    );
    for id in [server.id, server.id.wrapping_add(1)] {
        assert_eq!(refused(&mut client, id), Some(ErrorKind::InvalidData));
    }
}

#[test]
fn l2tp_policy_rejects_success_without_a_prior_response_id() {
    for id in [0, 1, 255] {
        let mut client = peer(L2TP);
        assert_eq!(refused(&mut client, id), Some(ErrorKind::InvalidData));
        assert!(client.last_id.is_none());
        assert!(!client.success_id_matches(id));
    }
}

/// Runs the scripted server against `peer`, after `change` altered each server packet.
fn converse(
    mut server: crate::testing::EapTlsServer,
    peer: &mut Peer,
    mut change: impl FnMut(&mut Vec<u8>),
) -> Result<Zeroizing<[u8; 64]>> {
    let mut packet = server.start();
    loop {
        change(&mut packet);
        match peer.step(&packet)? {
            Action::Reply(reply) => packet = server.handle(&reply),
            Action::Authenticated(msk) => {
                assert_eq!(server.msk().as_deref(), Some(&msk[..]));
                return Ok(msk);
            }
        }
    }
}

#[test]
fn a_length_repeated_in_every_fragment_is_accepted_but_not_a_changed_one() {
    for version in [&TLS13, &TLS12] {
        let start = || {
            let mut server = crate::testing::EapTlsServer::new(server_with(version, true));
            server.repeat_length = true;
            server
        };
        converse(start(), &mut peer(L2TP), |_| {}).expect("a repeated length is accepted");
        let mut lengths = 0;
        let changed = converse(start(), &mut peer(L2TP), |packet| {
            if packet.len() > 10 && packet[4] == TYPE && packet[5] & L != 0 {
                lengths += 1;
                if lengths == 2 {
                    packet[9] ^= 1;
                }
            }
        });
        assert_eq!(
            changed.err().map(|e| e.kind()),
            Some(ErrorKind::InvalidData)
        );
    }
}
