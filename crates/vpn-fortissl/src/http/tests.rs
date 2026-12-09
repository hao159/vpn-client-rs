use secrecy::ExposeSecret;

use super::*;

fn parse_all(raw: &[u8]) -> Response {
    let (r, used) = parse_response(raw, true).unwrap().unwrap();
    assert_eq!(used, raw.len());
    r
}

#[test]
fn content_length_body_and_session_cookie() {
    let raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: other=1\r\n\
        Set-Cookie: SVPNCOOKIE=abc%2Fdef; path=/; secure\r\nContent-Length: 5\r\n\r\nhello";
    let r = parse_all(raw);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"hello");
    assert_eq!(r.cookie.unwrap().expose_secret(), "abc%2Fdef");
}

#[test]
fn a_cleared_or_malformed_cookie_is_ignored() {
    for header in [
        "SVPNCOOKIE=; path=/",
        "SVPNCOOKIE=a b",
        "svpncookie=abc",
        "SVPNCOOKIEX=abc",
    ] {
        let raw = format!("HTTP/1.1 200 OK\r\nSet-Cookie: {header}\r\nContent-Length: 0\r\n\r\n");
        assert!(parse_all(raw.as_bytes()).cookie.is_none(), "{header}");
    }
    let quoted = b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=\"q1\"\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(parse_all(quoted).cookie.unwrap().expose_secret(), "q1");
}

#[test]
fn chunked_body_is_decoded() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nret=\r\n3\r\n1,x\r\n0\r\nX-Trailer: y\r\n\r\n";
    assert_eq!(parse_all(raw).body, b"ret=1,x");
}

#[test]
fn body_until_close_needs_eof() {
    let raw = b"HTTP/1.1 200 OK\r\n\r\npartial";
    assert!(parse_response(raw, false).unwrap().is_none());
    assert_eq!(parse_all(raw).body, b"partial");
}

#[test]
fn partial_input_waits_and_truncation_fails() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
    assert!(parse_response(raw, false).unwrap().is_none());
    assert_eq!(
        parse_response(raw, true).unwrap_err(),
        ParseError::Truncated
    );
    assert!(parse_response(b"HTTP/1.1 20", false).unwrap().is_none());
    assert_eq!(
        parse_response(b"HTTP/1.1 20", true).unwrap_err(),
        ParseError::Truncated
    );
}

#[test]
fn responses_are_bounded() {
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        MAX_RESPONSE
    );
    assert_eq!(
        parse_response(raw.as_bytes(), false).unwrap_err(),
        ParseError::TooLarge
    );
    let mut head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    head.extend(std::iter::repeat_n(b'a', MAX_RESPONSE + 1));
    assert_eq!(
        parse_response(&head, false).unwrap_err(),
        ParseError::TooLarge
    );
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFF\r\n";
    assert_eq!(
        parse_response(chunked, false).unwrap_err(),
        ParseError::TooLarge
    );
}

#[test]
fn malformed_responses_are_refused() {
    for raw in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc",
        b"NOT HTTP\r\n\r\n",
    ] {
        assert!(
            matches!(parse_response(raw, true), Err(ParseError::Malformed(_))),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let prefixes: [&[u8]; 3] = [
        b"",
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    ];
    for i in 0..20_000 {
        let len = (next() % 300) as usize;
        let mut buf = prefixes[i % 3].to_vec();
        buf.extend((0..len).map(|_| {
            let r = next();
            // Bias towards the bytes HTTP framing cares about.
            match r % 8 {
                0 => b'\r',
                1 => b'\n',
                2 => b':',
                _ => (r >> 8) as u8,
            }
        }));
        let _ = parse_response(&buf, i % 2 == 0);
    }
}

#[test]
fn requests_carry_the_fixed_headers_and_the_cookie() {
    let cookie = SecretString::from("c00kie".to_owned());
    let mut form = Form::default();
    form.push("a", "b&c");
    let req = request(
        "POST",
        "/remote/logincheck",
        "gw:8443",
        Some(&cookie),
        Some(&form),
        true,
    );
    let text = String::from_utf8(req.to_vec()).unwrap();
    assert_eq!(
        text,
        "POST /remote/logincheck HTTP/1.1\r\nHost: gw:8443\r\nUser-Agent: Mozilla/5.0 SV1\r\n\
         Accept: */*\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: 7\r\nCookie: SVPNCOOKIE=c00kie\r\n\r\na=b%26c"
    );
}

fn endpoint(port: u16) -> Endpoint {
    endpoint_named("Gw.Example.Test", port)
}

fn endpoint_named(server_name: &str, port: u16) -> Endpoint {
    let (ca, _, _) = crate::config::tests::test_pems();
    Endpoint::new(&crate::FortiSslConfig {
        gateway: crate::Gateway {
            host: "127.0.0.1".into(),
            port,
        },
        ca_pem: ca,
        server_name: server_name.into(),
        auth: crate::Auth::Password {
            username: "a".into(),
            password: SecretString::from("b".to_owned()),
            otp: vpn_core::OtpMode::None,
        },
        ..crate::FortiSslConfig::default()
    })
    .unwrap()
}

#[test]
fn redirects_stay_on_the_same_origin() {
    let ep = endpoint(8443);
    assert_eq!(ep.authority, "Gw.Example.Test:8443");
    let same = |l: &str| same_origin_target(l, &ep);
    assert_eq!(
        same("/remote/login?x=1").as_deref(),
        Some("/remote/login?x=1")
    );
    assert_eq!(
        same("https://gw.example.test:8443/a").as_deref(),
        Some("/a")
    );
    assert_eq!(same("HTTPS://GW.EXAMPLE.TEST:8443").as_deref(), Some("/"));
    assert_eq!(
        same("https://gw.example.test:8443?q").as_deref(),
        Some("/?q")
    );
    for other in [
        "//evil.test/a",
        "http://gw.example.test:8443/a",
        "https://gw.example.test/a",
        "https://gw.example.test:8443.evil.test/a",
        "https://evil.test/a",
        "https://gw.example.test:8443@evil.test/a",
        "relative/path",
        "/a b",
        "",
    ] {
        assert_eq!(same(other), None, "{other}");
    }
    let default_port = endpoint(443);
    assert_eq!(default_port.authority, "Gw.Example.Test");
    assert_eq!(
        same_origin_target("https://gw.example.test:443/x", &default_port).as_deref(),
        Some("/x")
    );
}

#[test]
fn an_ipv6_gateway_is_bracketed_with_or_without_a_port() {
    assert_eq!(endpoint_named("::1", 443).authority, "[::1]");
    assert_eq!(endpoint_named("::1", 8443).authority, "[::1]:8443");
    assert_eq!(endpoint_named("192.0.2.1", 443).authority, "192.0.2.1");
}
