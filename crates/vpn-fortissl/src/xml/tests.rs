use super::*;
use crate::testing::DEFAULT_XML;

fn net(s: &str) -> Ipv4Net {
    s.parse().unwrap()
}

#[test]
fn the_documented_example_is_read() {
    let x = parse(DEFAULT_XML.as_bytes()).unwrap();
    assert_eq!(x.address, Ipv4Addr::new(10, 212, 134, 200));
    assert_eq!(
        x.dns,
        vec![Ipv4Addr::new(10, 0, 0, 53), Ipv4Addr::new(172, 16, 9, 9)]
    );
    assert_eq!(x.includes, vec![net("10.0.0.0/16")]);
    assert_eq!(x.excludes, vec![net("192.168.0.0/24")]);
    assert_eq!(x.idle_timeout, Some(Duration::from_secs(3600)));
    assert_eq!(x.auth_timeout, Some(Duration::from_secs(18000)));
}

#[test]
fn dns_servers_outside_the_includes_get_host_routes() {
    let x = parse(DEFAULT_XML.as_bytes()).unwrap();
    let cfg = x.tunnel_config(1354, &[Ipv4Addr::new(10, 0, 0, 54), Ipv4Addr::UNSPECIFIED]);
    assert_eq!(
        cfg.addresses,
        vec!["10.212.134.200/32".parse::<IpNet>().unwrap()]
    );
    assert_eq!(
        cfg.routes,
        vec![
            "10.0.0.0/16".parse::<IpNet>().unwrap(),
            "172.16.9.9/32".parse().unwrap()
        ]
    );
    let dns: Vec<IpAddr> = ["10.0.0.53", "172.16.9.9", "10.0.0.54"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(cfg.dns, dns);
    assert_eq!(cfg.mtu, 1354);
    cfg.validate().unwrap();
    assert!(
        x.excludes_warning()
            .unwrap()
            .contains("1 split-tunnel exclude")
    );
}

#[test]
fn no_includes_is_a_full_tunnel() {
    let xml = r#"<sslvpn-tunnel><ipv4><assigned-addr ipv4="10.1.2.3"/><dns ip="8.8.8.8"/></ipv4></sslvpn-tunnel>"#;
    let x = parse(xml.as_bytes()).unwrap();
    let cfg = x.tunnel_config(1354, &[]);
    assert_eq!(cfg.routes, vec!["0.0.0.0/0".parse::<IpNet>().unwrap()]);
    assert!(x.excludes_warning().is_none());
    assert_eq!(x.idle_timeout, None);
}

#[test]
fn elements_are_found_at_any_depth_and_ipv6_is_ignored() {
    let xml = r#"<sslvpn-tunnel>
        <assigned-addr ipv4="10.9.9.9"/>
        <ipv6><assigned-addr ipv4="10.7.7.7"/><dns ip="10.7.7.53"/></ipv6>
        <x><split-tunnel-info><addr ip="10.9.0.5" mask="255.255.0.0"/></split-tunnel-info></x>
        <idle-timeout val="0"/>
        </sslvpn-tunnel>"#;
    let x = parse(xml.as_bytes()).unwrap();
    assert_eq!(x.address, Ipv4Addr::new(10, 9, 9, 9));
    assert!(x.dns.is_empty());
    assert_eq!(x.includes, vec![net("10.9.0.0/16")]);
    assert_eq!(x.idle_timeout, None);
}

#[test]
fn invalid_documents_are_refused() {
    let cases: &[(&str, XmlError)] = &[
        ("<sslvpn-tunnel><ipv4>", XmlError::Malformed),
        ("<other/>", XmlError::WrongRoot),
        ("<sslvpn-tunnel/>", XmlError::NoAddress),
        (
            r#"<!DOCTYPE x [<!ENTITY a "aaaa">]><sslvpn-tunnel/>"#,
            XmlError::Malformed,
        ),
        (
            r#"<sslvpn-tunnel><assigned-addr ipv4="10.0.0.300"/></sslvpn-tunnel>"#,
            XmlError::Invalid("not an IPv4 address"),
        ),
        (
            r#"<sslvpn-tunnel><assigned-addr ipv4="0.0.0.0"/></sslvpn-tunnel>"#,
            XmlError::Invalid("assigned address is not a unicast address"),
        ),
        (
            r#"<sslvpn-tunnel><assigned-addr ipv4="10.0.0.1"/><assigned-addr ipv4="10.0.0.2"/></sslvpn-tunnel>"#,
            XmlError::Invalid("several assigned addresses"),
        ),
        (
            r#"<sslvpn-tunnel><assigned-addr ipv4="10.0.0.1"/><split-tunnel-info><addr ip="10.0.0.0" mask="255.0.255.0"/></split-tunnel-info></sslvpn-tunnel>"#,
            XmlError::Invalid("split-tunnel mask is not contiguous"),
        ),
        (
            r#"<sslvpn-tunnel><assigned-addr ipv4="10.0.0.1"/><auth-timeout val="-1"/></sslvpn-tunnel>"#,
            XmlError::Invalid("timeout is not a number of seconds"),
        ),
    ];
    for (xml, expected) in cases {
        assert_eq!(parse(xml.as_bytes()).unwrap_err(), *expected, "{xml}");
    }
    assert_eq!(parse(b"\xff\xfe").unwrap_err(), XmlError::NotText);
}

#[test]
fn truncated_and_oversized_input_is_refused() {
    for cut in [1, 10, DEFAULT_XML.len() / 2, DEFAULT_XML.len() - 20] {
        assert!(
            parse(&DEFAULT_XML.as_bytes()[..cut]).is_err(),
            "cut at {cut}"
        );
    }
    let mut big = String::from("<sslvpn-tunnel>");
    while big.len() <= MAX_XML {
        big.push_str("<x/>");
    }
    assert_eq!(parse(big.as_bytes()).unwrap_err(), XmlError::TooLarge);
    let mut many = String::from("<sslvpn-tunnel>");
    for _ in 0..5000 {
        many.push_str("<a/>");
    }
    many.push_str("</sslvpn-tunnel>");
    assert_eq!(parse(many.as_bytes()).unwrap_err(), XmlError::Malformed);
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut seed = 0x0123_4567_89ab_cdefu64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let base = DEFAULT_XML.as_bytes();
    for _ in 0..5_000 {
        let mut buf = base.to_vec();
        for _ in 0..(next() % 8) {
            let at = (next() as usize) % buf.len();
            buf[at] = (next() >> 8) as u8;
        }
        let _ = parse(&buf);
        let len = (next() % 200) as usize;
        let noise: Vec<u8> = (0..len)
            .map(|_| b"<>/=\" a-z"[(next() % 9) as usize])
            .collect();
        let _ = parse(&noise);
    }
}
