//! `PUSH_REPLY` parsing. Fails closed on anything that would change the data-channel
//! framing (compression), weaken key derivation (no TLS-EKM) or leave the tunnel
//! ambiguous (duplicate or missing address, cipher or peer id).
//!
//! Unknown options are logged by name only, and `auth-token` values are held in
//! [`PushedSecret`]: pushed secrets never reach logs or errors.
//!
//! A `PUSH_REPLY` after setup goes through [`parse_update`] instead, which takes only
//! the session token and never changes the tunnel.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ipnet::{Ipv4Net, Ipv6Net};
use vpn_core::{VpnError, is_tunnel_unicast_v6};
use zeroize::Zeroizing;

use crate::config::MAX_CREDENTIAL_LEN;

/// The only data-channel cipher this client offers.
pub(crate) const CIPHER: &str = "AES-256-GCM";
/// Largest valid peer id plus one (24-bit field).
const PEER_ID_LIMIT: u32 = 1 << 24;
/// Longest accepted `auth-token`: openvpn's largest `USER_PASS_LEN` (4096, in builds
/// with PKCS#11) without the NUL. The server that issues a token also accepts it back.
pub(crate) const MAX_TOKEN_LEN: usize = 4095;

/// A secret value from a push (`auth-token`, or the decoded `auth-token-user`):
/// zeroized on drop and never printed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PushedSecret(pub(crate) Zeroizing<String>);

impl fmt::Debug for PushedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PushedSecret(<redacted>)")
    }
}

/// The session token options of a push: `auth-token` and `auth-token-user`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct AuthTokenPush {
    /// `auth-token`: sent instead of the password from the next key method 2 on.
    pub(crate) token: Option<PushedSecret>,
    /// `auth-token-user`, base64-decoded: the username sent with the token.
    pub(crate) user: Option<PushedSecret>,
}

impl AuthTokenPush {
    /// Takes `auth-token` or `auth-token-user`; false for any other option. Values are
    /// checked, never echoed.
    fn take(&mut self, name: &str, value: Option<&str>) -> Result<bool, PushError> {
        match name {
            "auth-token" => {
                let token = value
                    .filter(|t| t.len() <= MAX_TOKEN_LEN && t.bytes().all(|b| b.is_ascii_graphic()))
                    .ok_or_else(|| invalid("auth-token: malformed value"))?;
                set_once(
                    &mut self.token,
                    PushedSecret(Zeroizing::new(token.to_owned())),
                    "auth-token",
                )?;
            }
            "auth-token-user" => {
                let bad = || invalid("auth-token-user: malformed value");
                let decoded =
                    Zeroizing::new(STANDARD.decode(value.ok_or_else(bad)?).map_err(|_| bad())?);
                let user = std::str::from_utf8(&decoded).map_err(|_| bad())?;
                if user.is_empty()
                    || user.len() > MAX_CREDENTIAL_LEN
                    || user.chars().any(char::is_control)
                {
                    return Err(bad());
                }
                set_once(
                    &mut self.user,
                    PushedSecret(Zeroizing::new(user.to_owned())),
                    "auth-token-user",
                )?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// Validated options from one `PUSH_REPLY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PushOptions {
    /// Local tunnel address and its subnet (`ifconfig` under `topology subnet`).
    pub(crate) address: Ipv4Net,
    /// Pushed routes (`route`), excluding routes via `net_gateway`; `0.0.0.0/0` for a
    /// full tunnel (`redirect-gateway`).
    pub(crate) routes: Vec<Ipv4Net>,
    /// Local IPv6 tunnel address and its subnet (`ifconfig-ipv6`), if pushed.
    pub(crate) address6: Option<Ipv6Net>,
    /// Pushed IPv6 routes (`route-ipv6`), excluding routes via the host's own gateway;
    /// `::/0` for a full tunnel (`redirect-gateway ipv6`).
    pub(crate) routes6: Vec<Ipv6Net>,
    /// `route-gateway`, if pushed.
    pub(crate) route_gateway: Option<Ipv4Addr>,
    /// `dhcp-option DNS` and `DNS6` servers of both families, in order.
    pub(crate) dns: Vec<IpAddr>,
    /// Data-channel peer id. Without one, the data channel uses `DATA_V1` packets.
    pub(crate) peer_id: Option<u32>,
    /// `ping` interval in seconds.
    pub(crate) ping: Option<u32>,
    /// `ping-restart` timeout in seconds.
    pub(crate) ping_restart: Option<u32>,
    /// `tun-mtu`, if pushed.
    pub(crate) tun_mtu: Option<u16>,
    /// The server takes the data keys from the TLS exporter. Without this it derives them
    /// with the TLS 1.0 PRF, which the caller must refuse unless the connection allows it.
    pub(crate) tls_ekm: bool,
    /// The push names the data-channel cipher, always the one we offered.
    pub(crate) cipher_pushed: bool,
    /// `auth-token` and `auth-token-user`, if pushed.
    pub(crate) auth_token: AuthTokenPush,
}

/// What a `PUSH_REPLY` after setup carries: the server sends one with a fresh
/// `auth-token` after each renegotiation.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PushUpdate {
    /// `auth-token` and `auth-token-user`, if pushed.
    pub(crate) auth_token: AuthTokenPush,
    /// Options other than `auth-token`, `auth-token-user` and `peer-id`, which are
    /// ignored: the tunnel never changes after setup.
    pub(crate) ignored: u32,
}

/// Why a push was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PushError {
    /// Policy refusal (compression, no EKM, cipher not offered): terminal.
    #[error("{0}")]
    Refused(String),
    /// Malformed or inconsistent options.
    #[error("invalid push: {0}")]
    Invalid(String),
}

impl From<PushError> for VpnError {
    fn from(e: PushError) -> Self {
        match e {
            PushError::Refused(m) => VpnError::Rejected(m),
            PushError::Invalid(m) => VpnError::Handshake(m),
        }
    }
}

fn invalid(msg: impl Into<String>) -> PushError {
    PushError::Invalid(msg.into())
}

fn refused(msg: impl Into<String>) -> PushError {
    PushError::Refused(msg.into())
}

fn ipv4(s: Option<&str>, what: &str) -> Result<Ipv4Addr, PushError> {
    s.and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid(format!("{what}: bad IPv4 address")))
}

/// `addr[/bits]`; without the length, one host.
fn ipv6_net(s: Option<&str>, what: &str) -> Result<Ipv6Net, PushError> {
    s.and_then(|s| {
        s.parse()
            .ok()
            .or_else(|| s.parse::<Ipv6Addr>().ok().map(Ipv6Net::from))
    })
    .ok_or_else(|| invalid(format!("{what}: bad IPv6 network")))
}

/// Prefix length of a contiguous netmask.
fn prefix(mask: Ipv4Addr, what: &str) -> Result<u8, PushError> {
    let m = u32::from(mask);
    let len = m.leading_ones();
    if m.checked_shl(len).unwrap_or(0) != 0 {
        return Err(invalid(format!("{what}: non-contiguous netmask")));
    }
    Ok(len as u8)
}

fn number(s: Option<&str>, what: &str) -> Result<u32, PushError> {
    s.and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid(format!("{what}: bad number")))
}

fn set_once<T>(slot: &mut Option<T>, value: T, what: &str) -> Result<(), PushError> {
    if slot.replace(value).is_some() {
        return Err(invalid(format!("duplicate {what}")));
    }
    Ok(())
}

/// Parses the text of a `PUSH_REPLY,...` control message (without the NUL).
pub(crate) fn parse(message: &str) -> Result<PushOptions, PushError> {
    let body = message
        .strip_prefix("PUSH_REPLY")
        .ok_or_else(|| invalid("not a PUSH_REPLY"))?;
    let mut ifconfig: Option<(Ipv4Addr, Ipv4Addr)> = None;
    let mut topology: Option<String> = None;
    let mut peer_id: Option<u32> = None;
    let mut cipher: Option<String> = None;
    let mut ping: Option<u32> = None;
    let mut ping_restart: Option<u32> = None;
    let mut tun_mtu: Option<u16> = None;
    let mut route_gateway: Option<Ipv4Addr> = None;
    let mut ekm = false;
    let mut routes = Vec::new();
    let mut full_tunnel = false;
    let mut ifconfig6: Option<Ipv6Net> = None;
    let mut routes6 = Vec::new();
    let mut full_tunnel6 = false;
    let mut dns = Vec::new();
    let mut auth_token = AuthTokenPush::default();

    for option in body.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        let mut words = option.split_ascii_whitespace();
        let Some(name) = words.next() else { continue };
        refuse_challenge(name)?;
        if auth_token.take(name, words.clone().next())? {
            continue;
        }
        match name {
            // Every IPv4 destination of this session goes through the tunnel, and every
            // IPv6 one with `ipv6`. The other flags are about routes and DHCP of a host,
            // which this client never touches.
            "redirect-gateway" => {
                full_tunnel = !words.clone().any(|flag| flag == "!ipv4");
                full_tunnel6 = words.any(|flag| flag == "ipv6");
            }
            "comp-lzo" | "compress" => {
                return Err(refused(format!(
                    "server pushed `{name}`; compression is refused"
                )));
            }
            "push-continuation" => {
                if words.next() != Some("1") {
                    return Err(refused("multi-part push replies are not supported"));
                }
            }
            "ifconfig" => {
                let local = ipv4(words.next(), "ifconfig")?;
                let mask = ipv4(words.next(), "ifconfig")?;
                set_once(&mut ifconfig, (local, mask), "ifconfig")?;
            }
            "ifconfig-ipv6" => {
                let local = words.next().filter(|s| s.contains('/'));
                let local = ipv6_net(local, "ifconfig-ipv6")?;
                if !is_tunnel_unicast_v6(local.addr()) || local.prefix_len() == 0 {
                    return Err(invalid("ifconfig-ipv6: not a host address"));
                }
                // The server's end; a tunnel without neighbours has no use for it.
                if words.next().is_none_or(|r| r.parse::<Ipv6Addr>().is_err()) {
                    return Err(invalid("ifconfig-ipv6: bad remote address"));
                }
                set_once(&mut ifconfig6, local, "ifconfig-ipv6")?;
            }
            "route-ipv6" => {
                let net = ipv6_net(words.next(), "route-ipv6")?.trunc();
                if !matches!(words.next(), Some("net_gateway" | "net_gateway_ipv6")) {
                    routes6.push(net);
                }
            }
            "topology" => {
                let t = words.next().unwrap_or_default().to_owned();
                set_once(&mut topology, t, "topology")?;
            }
            "route" => {
                let net = ipv4(words.next(), "route")?;
                let mask = match words.next() {
                    Some(m) => ipv4(Some(m), "route")?,
                    None => Ipv4Addr::BROADCAST,
                };
                let via_net_gateway = words.next() == Some("net_gateway");
                let len = prefix(mask, "route")?;
                let net = Ipv4Net::new(net, len)
                    .map_err(|_| invalid("route: bad prefix"))?
                    .trunc();
                if !via_net_gateway {
                    routes.push(net);
                }
            }
            "route-gateway" => {
                let gw = ipv4(words.next(), "route-gateway")?;
                set_once(&mut route_gateway, gw, "route-gateway")?;
            }
            "dhcp-option" => {
                if let Some(kind @ ("DNS" | "DNS6")) = words.next() {
                    let addr = words
                        .next()
                        .and_then(|a| a.parse::<IpAddr>().ok())
                        .filter(|a| kind == "DNS" || a.is_ipv6())
                        .ok_or_else(|| invalid(format!("dhcp-option {kind}: bad address")))?;
                    dns.push(addr);
                }
            }
            "peer-id" => {
                let id = number(words.next(), "peer-id")?;
                if id >= PEER_ID_LIMIT {
                    return Err(invalid("peer-id: out of range"));
                }
                set_once(&mut peer_id, id, "peer-id")?;
            }
            "cipher" => {
                let c = words.next().unwrap_or_default().to_owned();
                set_once(&mut cipher, c, "cipher")?;
            }
            "ping" => {
                let v = number(words.next(), "ping")?;
                if !(1..=3600).contains(&v) {
                    return Err(invalid("ping: outside 1..=3600"));
                }
                set_once(&mut ping, v, "ping")?;
            }
            "ping-restart" => {
                let v = number(words.next(), "ping-restart")?;
                set_once(&mut ping_restart, v, "ping-restart")?;
            }
            "tun-mtu" => {
                let v = number(words.next(), "tun-mtu")?;
                let v = u16::try_from(v)
                    .ok()
                    .filter(|v| (576..=9000).contains(v))
                    .ok_or_else(|| invalid("tun-mtu: outside 576..=9000"))?;
                set_once(&mut tun_mtu, v, "tun-mtu")?;
            }
            "key-derivation" => ekm |= words.next() == Some("tls-ekm"),
            "protocol-flags" => ekm |= words.any(|w| w == "tls-ekm"),
            other => tracing::debug!(option = other, "ignoring pushed option"),
        }
    }

    match cipher.as_deref() {
        Some(CIPHER) => {}
        Some(_) => return Err(refused("server pushed a cipher this client did not offer")),
        None => {}
    }
    if topology.as_deref() != Some("subnet") {
        return Err(refused("only `topology subnet` is supported"));
    }
    let (local, mask) = ifconfig.ok_or_else(|| invalid("missing ifconfig"))?;
    if local.is_unspecified() || local.is_multicast() || local.is_broadcast() || local.is_loopback()
    {
        return Err(invalid("ifconfig: not a host address"));
    }
    let len = prefix(mask, "ifconfig")?;
    let address = Ipv4Net::new(local, len).map_err(|_| invalid("ifconfig: bad prefix"))?;
    if let (Some(p), Some(r)) = (ping, ping_restart)
        && r <= p
    {
        return Err(invalid("ping-restart must exceed ping"));
    }
    if ping_restart == Some(0) {
        return Err(invalid("ping-restart: zero"));
    }
    if full_tunnel {
        routes.push(Ipv4Net::default());
    }
    if full_tunnel6 {
        routes6.push(Ipv6Net::default());
    }
    Ok(PushOptions {
        address,
        routes,
        address6: ifconfig6,
        routes6,
        route_gateway,
        dns,
        peer_id,
        tls_ekm: ekm,
        cipher_pushed: cipher.is_some(),
        ping,
        ping_restart,
        tun_mtu,
        auth_token,
    })
}

/// Refuses the challenge and pending-authentication options by name: this client
/// answers neither, and going on without them would fail later with a vaguer error.
fn refuse_challenge(name: &str) -> Result<(), PushError> {
    if name.starts_with("CRV1") {
        return Err(refused(
            "server asked for challenge authentication (CRV1), which is not supported",
        ));
    }
    match name {
        "auth-pending" | "static-challenge" => Err(refused(format!(
            "server pushed `{name}`; challenge and pending authentication are not supported"
        ))),
        _ => Ok(()),
    }
}

/// Parses the text of a `PUSH_REPLY` received after setup. Takes `auth-token` and
/// `auth-token-user`, accepts `peer-id` without applying it (the data channel keeps its
/// peer id), and counts every other option as ignored, logged by name only.
pub(crate) fn parse_update(message: &str) -> Result<PushUpdate, PushError> {
    let body = message
        .strip_prefix("PUSH_REPLY")
        .ok_or_else(|| invalid("not a PUSH_REPLY"))?;
    let mut update = PushUpdate::default();
    for option in body.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        let mut words = option.split_ascii_whitespace();
        let Some(name) = words.next() else { continue };
        if update.auth_token.take(name, words.next())? || name == "peer-id" {
            continue;
        }
        update.ignored += 1;
        tracing::debug!(option = name, "ignoring option pushed after setup");
    }
    Ok(update)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use super::*;

    const BASE: &str = "PUSH_REPLY,route-gateway 10.208.0.1,topology subnet,ping 10,\
        ping-restart 60,dhcp-option DNS 10.208.0.1,ifconfig 10.208.0.2 255.255.255.0,\
        peer-id 3,cipher AES-256-GCM,protocol-flags cc-exit tls-ekm dyn-tls-crypt,tun-mtu 1500";

    fn with(extra: &str) -> String {
        format!("{BASE},{extra}")
    }

    fn without(name: &str) -> String {
        BASE.split(',')
            .filter(|o| o.split_ascii_whitespace().next() != Some(name))
            .collect::<Vec<_>>()
            .join(",")
    }

    #[test]
    fn base_reply_parses() {
        let p = parse(BASE).unwrap();
        assert_eq!(p.address, "10.208.0.2/24".parse().unwrap());
        assert_eq!(p.peer_id, Some(3));
        assert_eq!(p.dns, vec!["10.208.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(p.route_gateway, Some("10.208.0.1".parse().unwrap()));
        assert_eq!(
            (p.ping, p.ping_restart, p.tun_mtu),
            (Some(10), Some(60), Some(1500))
        );
        assert!(p.routes.is_empty());
    }

    #[test]
    fn ipv6_options_are_parsed() {
        let p = parse(BASE).unwrap();
        assert_eq!((p.address6, p.routes6.len()), (None, 0));
        let p = parse(&with(
            "ifconfig-ipv6 fd00:8::1000/64 fd00:8::1,route-ipv6 fd00:9::1/48,\
             route-ipv6 fd00:a::5 fd00:8::1 200,route-ipv6 2001:db8::/32 net_gateway,\
             route-ipv6 2001:db8::/32 net_gateway_ipv6,dhcp-option DNS fd00::53,\
             dhcp-option DNS6 fd00::54",
        ))
        .unwrap();
        assert_eq!(p.address6, Some("fd00:8::1000/64".parse().unwrap()));
        assert_eq!(
            p.routes6,
            ["fd00:9::/48", "fd00:a::5/128"].map(|n| n.parse::<Ipv6Net>().unwrap())
        );
        assert_eq!(
            p.dns,
            ["10.208.0.1", "fd00::53", "fd00::54"].map(|a| a.parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn malformed_ipv6_options_are_invalid() {
        for option in [
            "ifconfig-ipv6",
            "ifconfig-ipv6 fd00:8::2 fd00:8::1",
            "ifconfig-ipv6 fd00:8::2/129 fd00:8::1",
            "ifconfig-ipv6 fd00:8::2/0 fd00:8::1",
            "ifconfig-ipv6 fd00:8::2/64",
            "ifconfig-ipv6 fd00:8::2/64 10.0.0.1",
            "ifconfig-ipv6 10.0.0.2/24 fd00:8::1",
            "ifconfig-ipv6 ::/64 fd00:8::1",
            "ifconfig-ipv6 ::1/128 fd00:8::1",
            "ifconfig-ipv6 ff02::1/64 fd00:8::1",
            "ifconfig-ipv6 fe80::2/64 fe80::1",
            "ifconfig-ipv6 ::ffff:10.0.0.2/120 fd00:8::1",
            "ifconfig-ipv6 fd00:8::2/64 fd00:8::1,ifconfig-ipv6 fd00:8::3/64 fd00:8::1",
            "route-ipv6",
            "route-ipv6 10.0.0.0/8",
            "route-ipv6 fd00::/129",
            "dhcp-option DNS6 10.0.0.1",
            "dhcp-option DNS6",
        ] {
            assert!(
                matches!(parse(&with(option)), Err(PushError::Invalid(_))),
                "{option}"
            );
        }
    }

    #[test]
    fn key_derivation_option_also_signals_ekm() {
        let s = without("protocol-flags") + ",key-derivation tls-ekm";
        assert!(parse(&s).is_ok());
    }

    #[test]
    fn routes_are_parsed_and_net_gateway_routes_skipped() {
        let p = parse(&with(
            "route 192.168.7.0 255.255.255.0,route 10.9.9.9,route 1.2.3.0 255.255.255.0 net_gateway",
        ))
        .unwrap();
        assert_eq!(
            p.routes,
            vec![
                "192.168.7.0/24".parse::<Ipv4Net>().unwrap(),
                "10.9.9.9/32".parse().unwrap()
            ]
        );
    }

    #[test]
    fn a_push_without_ekm_or_cipher_says_so() {
        assert!(!parse(&without("cipher")).unwrap().cipher_pushed);
        assert!(parse(&with("ping-exit 5")).unwrap().cipher_pushed);
        assert!(parse(&with("ping-exit 5")).unwrap().tls_ekm);
        for s in [
            without("protocol-flags"),
            without("protocol-flags") + ",protocol-flags cc-exit",
            without("protocol-flags") + ",key-derivation other",
        ] {
            assert!(!parse(&s).unwrap().tls_ekm, "{s}");
        }
    }

    #[test]
    fn refusals_and_invalid_values() {
        let refused_cases = [
            with("comp-lzo no"),
            with("comp-lzo"),
            with("compress stub-v2"),
            with("compress lz4"),
            with("push-continuation 2"),
            without("cipher") + ",cipher AES-128-GCM",
            without("topology"),
            without("topology") + ",topology net30",
        ];
        for s in &refused_cases {
            assert!(matches!(parse(s), Err(PushError::Refused(_))), "{s}");
        }
        let invalid_cases = [
            with("cipher AES-256-GCM"),
            with("ifconfig 10.208.0.3 255.255.255.0"),
            with("peer-id 4"),
            without("ifconfig"),
            without("ifconfig") + ",ifconfig 10.208.0.2 255.0.255.0",
            without("ifconfig") + ",ifconfig 224.0.0.1 255.255.255.0",
            without("ifconfig") + ",ifconfig 255.255.255.255 255.255.255.255",
            without("ifconfig") + ",ifconfig 127.0.0.1 255.0.0.0",
            without("ifconfig") + ",ifconfig 0.0.0.0 255.255.255.0",
            without("peer-id") + ",peer-id 16777216",
            without("ping") + ",ping 0",
            without("ping") + ",ping 3601",
            without("ping-restart") + ",ping-restart 10",
            without("ping-restart") + ",ping-restart 5",
            with("route 10.0.0.0 255.0.0.255"),
            without("tun-mtu") + ",tun-mtu 100",
            with("dhcp-option DNS nope"),
            "PUSH_REQUEST".to_owned(),
        ];
        for s in &invalid_cases {
            assert!(matches!(parse(s), Err(PushError::Invalid(_))), "{s}");
        }
        assert!(matches!(
            VpnError::from(parse(&with("comp-lzo no")).unwrap_err()),
            VpnError::Rejected(_)
        ));
        assert!(parse(&with("push-continuation 1")).is_ok());
        assert!(parse(&(without("peer-id") + ",peer-id 16777215")).is_ok());
        assert_eq!(parse(&without("peer-id")).unwrap().peer_id, None);
    }

    /// The reply the lab's stock OpenVPN 2.6 server sent to the stock oracle client
    /// (pinned to `10.208.0.3`).
    #[test]
    fn lab_server_reply_parses() {
        let reply = include_str!("../tests/fixtures/push-reply-lab.txt").trim_end();
        let p = parse(reply).unwrap();
        assert_eq!(p.address, "10.208.0.3/24".parse().unwrap());
        assert_eq!(p.peer_id, Some(0));
        assert_eq!(p.dns, vec!["10.208.0.1".parse::<IpAddr>().unwrap()]);
    }

    /// The reply of a stock OpenVPN 2.6 server configured with `compress stub-v2`
    /// is refused: the offline proof of compression refusal.
    #[test]
    fn captured_compression_reply_is_refused() {
        let reply = include_str!("../tests/fixtures/push-reply-compress-stub-v2.txt").trim_end();
        assert!(matches!(parse(reply), Err(PushError::Refused(m)) if m.contains("compress")));
    }

    #[test]
    fn redirect_gateway_routes_every_destination_of_the_named_families() {
        let all: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        for push in [
            "redirect-gateway",
            "redirect-gateway def1",
            "redirect-gateway def1 bypass-dhcp ipv6",
            "redirect-gateway def1,route 192.0.2.0 255.255.255.0 net_gateway",
        ] {
            assert_eq!(parse(&with(push)).unwrap().routes, [all], "{push}");
        }
        let all6: Ipv6Net = "::/0".parse().unwrap();
        for (push, routes6) in [
            ("redirect-gateway def1", &[][..]),
            ("redirect-gateway def1 ipv6", &[all6]),
            ("redirect-gateway ipv6 !ipv4", &[all6]),
            ("redirect-private def1 ipv6", &[]),
        ] {
            assert_eq!(parse(&with(push)).unwrap().routes6, routes6, "{push}");
        }
        // Not for IPv4, or only the flags without the default route.
        for push in ["redirect-gateway ipv6 !ipv4", "redirect-private def1"] {
            assert!(parse(&with(push)).unwrap().routes.is_empty(), "{push}");
        }
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn auth_token_value_never_logged() {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let secret = "SESS_ID_AT_c2VjcmV0LXRva2Vu";
        tracing::subscriber::with_default(subscriber, || {
            let p = parse(&with(&format!(
                "auth-token {secret},auth-token-user ZGVjb2RlZC14OQ==,x-unknown 1"
            )));
            let p = p.unwrap();
            tracing::debug!(?p, "parsed");
            let u = parse_update(&format!("PUSH_REPLY,auth-token {secret},route 1.2.3.4"));
            tracing::debug!(?u, "parsed update");
        });
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("x-unknown"), "option name is logged: {log}");
        assert!(log.contains("<redacted>"), "{log}");
        assert!(!log.contains(secret));
        assert!(!log.contains("ZGVjb2RlZC14OQ=="));
        assert!(
            !log.contains("decoded-x9"),
            "decoded auth-token-user: {log}"
        );
    }

    #[test]
    fn auth_token_and_user_are_taken_from_the_first_push() {
        let p = parse(&with("auth-token SESS_ID_AT_abc,auth-token-user dmVyeQ==")).unwrap();
        assert_eq!(p.auth_token.token.unwrap().0.as_str(), "SESS_ID_AT_abc");
        assert_eq!(p.auth_token.user.unwrap().0.as_str(), "very");
        assert_eq!(parse(BASE).unwrap().auth_token, AuthTokenPush::default());
        for bad in [
            "auth-token",
            "auth-token a,auth-token b",
            "auth-token-user !!!",
            "auth-token-user AA==",
            "auth-token-user",
        ] {
            assert!(
                matches!(parse(&with(bad)), Err(PushError::Invalid(_))),
                "{bad}"
            );
        }
        let long = "t".repeat(MAX_TOKEN_LEN + 1);
        assert!(parse(&with(&format!("auth-token {long}"))).is_err());
        let longest = "t".repeat(MAX_TOKEN_LEN);
        assert!(parse(&with(&format!("auth-token {longest}"))).is_ok());
    }

    #[test]
    fn challenge_and_pending_authentication_are_refused_by_name() {
        for option in [
            "auth-pending 60",
            "static-challenge Enter_PIN 1",
            "CRV1:R,E:c3RhdGU=:dXNlcg==:Enter code",
        ] {
            let err = VpnError::from(parse(&with(option)).unwrap_err());
            assert!(
                matches!(&err, VpnError::Rejected(m) if m.contains("not supported")),
                "{option}: {err}"
            );
            assert!(!err.to_string().contains("c3RhdGU"), "{err}");
        }
    }

    #[test]
    fn a_push_after_setup_takes_only_the_token() {
        let u = parse_update(&format!(
            "{BASE},auth-token SESS_ID_AT_new,auth-token-user dXNlcg=="
        ))
        .unwrap();
        assert_eq!(u.auth_token.token.unwrap().0.as_str(), "SESS_ID_AT_new");
        assert_eq!(u.auth_token.user.unwrap().0.as_str(), "user");
        // Every option of BASE but peer-id is ignored.
        assert_eq!(u.ignored, 9);
        let u = parse_update("PUSH_REPLY,auth-token SESS_ID_AT_x,peer-id 9").unwrap();
        assert_eq!(u.ignored, 0);
        let u = parse_update("PUSH_REPLY,route 10.0.0.0 255.0.0.0,redirect-gateway def1").unwrap();
        assert_eq!((u.auth_token, u.ignored), (AuthTokenPush::default(), 2));
        assert!(parse_update("PUSH_REPLY,auth-token").is_err());
        assert!(parse_update("AUTH_FAILED").is_err());
    }
}
