//! Entry points for coverage-guided fuzzing and benchmarks.
//!
//! Each target feeds untrusted bytes to the parser the client runs on gateway or browser
//! input, ignores the result and never relaxes a check. Nothing here does I/O.

use std::sync::OnceLock;

use bytes::Bytes;
use tokio::time::Instant;

use super::gateway::{
    callback_request, challenge_body, html_form_page, response_bytes, set_cookie,
};
use super::peer::{IPCP, IPV4, LCP, MAGIC, ctl, encode_options, frame as fixture_frame};
use super::{CHALLENGE_MESSAGE, DEFAULT_XML, udp_probe};
use crate::config::{DEFAULT_MRU, DEFAULT_SAML_PORT};
use crate::frame::{Decoder, FrameError, PPP_OVERHEAD};
use crate::ppp::Link;
use crate::{form, frame, http, ppp, saml, xml};

/// Largest PPP packet the frame decoder accepts before LCP agrees on an MRU, as the
/// engine sets it for the default MRU.
pub const MAX_PPP: usize = DEFAULT_MRU as usize + PPP_OVERHEAD;

/// One clock reading shared by every call, so a crash reproduces from its input alone.
fn fixed_now() -> Instant {
    static NOW: OnceLock<Instant> = OnceLock::new();
    *NOW.get_or_init(Instant::now)
}

/// A gateway HTTP response: header parsing, cookie and `Location` handling, and
/// `Content-Length`, chunked or until-close body framing. The input is parsed both
/// while more bytes may come and as the complete connection.
pub fn fortissl_http_response(data: &[u8]) {
    let _ = http::parse_response(data, false);
    let _ = http::parse_response(data, true);
}

/// The tunnel configuration XML, then the interface configuration and warning derived
/// from it.
pub fn fortissl_xml(data: &[u8]) {
    if let Ok(x) = xml::parse(data) {
        let _ = x.tunnel_config(DEFAULT_MRU, &[]).validate();
        let _ = x.excludes_warning();
    }
}

/// A token challenge body (`name=value` pairs) and an HTML login form scan.
pub fn fortissl_form(data: &[u8]) {
    let _ = form::parse_pairs(data);
    let _ = form::parse_inputs(data);
}

/// The frame reassembler fed `data` in pieces. Each piece starts at the current offset
/// and is `1 + data[offset]` bytes long, so the input chooses its own chunking.
pub fn fortissl_frames(data: &[u8]) {
    let mut decoder = Decoder::new(MAX_PPP);
    let mut rest = data;
    while let Some(&first) = rest.first() {
        let (piece, tail) = rest.split_at((1 + usize::from(first)).min(rest.len()));
        rest = tail;
        decoder.push(piece);
        if drain(&mut decoder).is_err() {
            // The stream is no longer framed; the engine ends the tunnel here.
            return;
        }
    }
    let _ = decoder.take_dropped();
}

/// Takes every complete packet; the count, or the framing error.
fn drain(decoder: &mut Decoder) -> Result<usize, FrameError> {
    let mut packets = 0;
    while decoder.next_packet()?.is_some() {
        packets += 1;
    }
    Ok(packets)
}

/// A PPP packet: the protocol split, the control header and its options, then the same
/// packet through a fresh LCP/IPCP link, which is where the engine sends it.
pub fn ppp_control(data: &[u8]) {
    let info = match ppp::split(data) {
        Some((_, at)) => &data[at..],
        None => data,
    };
    if let Some(control) = ppp::parse_control(info) {
        let _ = ppp::parse_options(control.data);
    }
    let _ = ppp::parse_options(data);
    let mut link = Link::new(DEFAULT_MRU, super::ASSIGNED);
    let _ = link.on_packet(Bytes::copy_from_slice(data), fixed_now());
}

/// A request head arriving at the SAML callback listener on the default port: the same
/// check the listener runs before it trusts an id.
pub fn saml_callback(data: &[u8]) {
    let _ = saml::check_callback(data, DEFAULT_SAML_PORT);
}

/// Appends `ppp` framed for the tunnel, through the client's encoder.
///
/// # Panics
///
/// Panics if `ppp` is longer than a frame can describe (65 529 bytes).
pub fn encode_frame(ppp: &[u8], out: &mut Vec<u8>) {
    frame::encode(ppp, out);
}

/// Reassembles `stream` read `chunk` bytes at a time (at least one) with a decoder
/// accepting [`MAX_PPP`]-byte packets. Returns the packets taken, or `None` when the
/// stream is not framed.
pub fn reassemble_frames(stream: &[u8], chunk: usize) -> Option<usize> {
    let mut decoder = Decoder::new(MAX_PPP);
    let mut packets = 0;
    for piece in stream.chunks(chunk.max(1)) {
        decoder.push(piece);
        packets += drain(&mut decoder).ok()?;
    }
    Some(packets)
}

/// Seed inputs per target, built from the in-process gateway fixture and the unit-test
/// vectors.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();

    let cookie = [set_cookie("0123456789abcdef0123456789abcdef")];
    let http_seeds = [
        response_bytes("200 OK", &cookie, b"ret=1,redir=/remote/fortisslvpn"),
        response_bytes("200 OK", &[], b"ret=0"),
        response_bytes("200 OK", &[], challenge_body(false).as_bytes()),
        response_bytes("200 OK", &[], challenge_body(true).as_bytes()),
        response_bytes("401 Unauthorized", &[], html_form_page("alice").as_bytes()),
        response_bytes("405 Method Not Allowed", &[], b""),
        response_bytes("200 OK", &[], b"<html>identity provider</html>"),
        response_bytes("200 OK", &[], DEFAULT_XML.as_bytes()),
        b"HTTP/1.1 302 Found\r\nLocation: /remote/login\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nret=\r\n3\r\n1,x\r\n0\r\nX-Trailer: y\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=\"q1\"\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\n\r\npartial".to_vec(),
    ];
    out.extend(
        http_seeds
            .into_iter()
            .map(|s| ("fortissl_http_response", s)),
    );

    out.push(("fortissl_xml", DEFAULT_XML.as_bytes().to_vec()));
    out.push((
        "fortissl_xml",
        br#"<sslvpn-tunnel><ipv4><assigned-addr ipv4="10.1.2.3"/><dns ip="8.8.8.8"/></ipv4></sslvpn-tunnel>"#
            .to_vec(),
    ));

    let form_seeds = [
        challenge_body(false).into_bytes(),
        challenge_body(true).into_bytes(),
        html_form_page("alice").into_bytes(),
        format!("ret=2,reqid=17,grp=a&b=c+d%;,tokeninfo=,chal_msg={CHALLENGE_MESSAGE}\r\n,junk")
            .into_bytes(),
    ];
    out.extend(form_seeds.into_iter().map(|s| ("fortissl_form", s)));

    let lcp_request = ctl(
        LCP,
        1,
        1,
        &encode_options(&[
            (1, DEFAULT_MRU.to_be_bytes().to_vec()),
            (5, MAGIC.to_be_bytes().to_vec()),
        ]),
    );
    let ipcp_nak = ctl(
        IPCP,
        3,
        1,
        &encode_options(&[(3, vec![10, 212, 134, 200]), (129, vec![10, 0, 0, 53])]),
    );
    let ipv4 = fixture_frame(IPV4, &udp_probe());
    let echo = ctl(LCP, 9, 2, &MAGIC.to_be_bytes());
    let mut stream = lcp_request.clone();
    stream.extend_from_slice(&ipcp_nak);
    stream.extend_from_slice(&ipv4);
    stream.extend_from_slice(&echo);
    for s in [lcp_request.clone(), ipv4.clone(), stream] {
        out.push(("fortissl_frames", s));
    }

    // A frame's PPP packet starts after the 6-byte header.
    for framed in [&lcp_request, &ipcp_nak, &ipv4, &echo] {
        out.push(("ppp_control", framed[frame::HEADER_LEN..].to_vec()));
    }
    out.push(("ppp_control", vec![1, 7, 0, 6, 0xaa, 0xbb, 0xcc]));

    let port = DEFAULT_SAML_PORT;
    let callbacks = [
        callback_request(
            "/?id=abc-1._~",
            &format!("127.0.0.1:{port}"),
            Some("document"),
        ),
        callback_request("/?x=1&id=z&y=2", &format!("localhost:{port}"), None),
        callback_request("/favicon.ico", &format!("127.0.0.1:{port}"), Some("image")),
        callback_request("/?id=a", "evil.test", Some("document")),
    ];
    out.extend(
        callbacks
            .into_iter()
            .map(|s| ("saml_callback", s.into_bytes())),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adversarial() -> Vec<Vec<u8>> {
        vec![Vec::new(), vec![0], vec![0xff; 64]]
    }

    fn run(target: &str, entry: fn(&[u8])) {
        let seeds: Vec<Vec<u8>> = seeds()
            .into_iter()
            .filter(|(t, _)| *t == target)
            .map(|(_, s)| s)
            .collect();
        assert!(!seeds.is_empty(), "no seeds for {target}");
        for input in seeds.iter().chain(&adversarial()) {
            entry(input);
        }
    }

    #[test]
    fn http_response_entry_survives_seeds_and_junk() {
        run("fortissl_http_response", fortissl_http_response);
    }

    #[test]
    fn xml_entry_survives_seeds_and_junk() {
        run("fortissl_xml", fortissl_xml);
    }

    #[test]
    fn form_entry_survives_seeds_and_junk() {
        run("fortissl_form", fortissl_form);
    }

    #[test]
    fn frame_entry_survives_seeds_and_junk() {
        run("fortissl_frames", fortissl_frames);
    }

    #[test]
    fn ppp_control_entry_survives_seeds_and_junk() {
        run("ppp_control", ppp_control);
    }

    #[test]
    fn saml_callback_entry_survives_seeds_and_junk() {
        run("saml_callback", saml_callback);
    }

    #[test]
    fn seeds_reach_the_accepting_paths() {
        let all = seeds();
        let first = |t: &str| all.iter().find(|(n, _)| *n == t).unwrap().1.clone();
        assert!(matches!(
            http::parse_response(&first("fortissl_http_response"), true),
            Ok(Some(_))
        ));
        assert!(xml::parse(&first("fortissl_xml")).is_ok());
        assert!(saml::check_callback(&first("saml_callback"), DEFAULT_SAML_PORT).is_ok());
        let stream = &all
            .iter()
            .rfind(|(n, _)| *n == "fortissl_frames")
            .unwrap()
            .1;
        assert_eq!(reassemble_frames(stream, 7), Some(4));
    }

    #[test]
    fn framing_helpers_round_trip_through_the_real_codec() {
        let mut stream = Vec::new();
        for len in [0usize, 1, 300, MAX_PPP] {
            encode_frame(&vec![0x5a; len], &mut stream);
        }
        for chunk in [0, 1, 5, 16 * 1024] {
            assert_eq!(reassemble_frames(&stream, chunk), Some(4));
        }
        assert_eq!(reassemble_frames(&[0, 10, 0x50, 0x51, 0, 4], 3), None);
    }
}
