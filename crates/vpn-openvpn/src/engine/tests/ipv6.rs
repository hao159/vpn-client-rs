//! IPv6 beside IPv4 in one tunnel.

use super::*;

fn client(redirect_ipv6: bool) -> OpenVpnConfig {
    let mut client = OpenVpnConfig::new(Vec::new(), "");
    client.redirect_gateway_ipv6 = redirect_ipv6;
    client
}

/// The tunnel's IPv6 addresses, routes and DNS servers, and the warnings.
fn ipv6_of(
    pushed: &str,
    client: &OpenVpnConfig,
) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let push = crate::push::parse(&format!("{PUSH_REPLY}{pushed}")).unwrap();
    let (c, warnings) = tunnel_config(&push, client).unwrap();
    let nets = |nets: &[IpNet]| {
        nets.iter()
            .filter(|n| n.addr().is_ipv6())
            .map(IpNet::to_string)
            .collect()
    };
    assert!(c.addresses[0].addr().is_ipv4() && c.dns[0].is_ipv4());
    let dns = c
        .dns
        .iter()
        .filter(|d| d.is_ipv6())
        .map(IpAddr::to_string)
        .collect();
    (nets(&c.addresses), nets(&c.routes), dns, warnings)
}

#[test]
fn a_pushed_ipv6_address_brings_its_routes_and_dns_servers() {
    let pushed = format!("{PUSH_IPV6},dhcp-option DNS fd00:9::53");
    let (addresses, routes, dns, warnings) = ipv6_of(&pushed, &client(false));
    assert_eq!(addresses, ["fd00:8::2/64"]);
    assert_eq!(routes, ["fd00:8::/64", "fd00:9::/64"]);
    assert_eq!(dns, ["fd00:9::53"]);
    assert!(warnings.is_empty(), "{warnings:?}");
    // Addresses that the packet filter never lets into a tunnel are no DNS servers.
    for server in ["fe80::53", "::ffff:10.0.0.53"] {
        let pushed = format!("{PUSH_IPV6},dhcp-option DNS {server}");
        let (_, _, dns, warnings) = ipv6_of(&pushed, &client(true));
        assert!(dns.is_empty(), "{server}");
        assert!(
            matches!(&warnings[..], [w] if w.contains("no address inside a tunnel")),
            "{warnings:?}"
        );
    }
    // The default route is there once, whoever asked for it.
    for (extra, local) in [
        ("", true),
        (",redirect-gateway ipv6", false),
        (",redirect-gateway ipv6", true),
    ] {
        let (_, routes, _, _) = ipv6_of(&format!("{PUSH_IPV6}{extra}"), &client(local));
        assert_eq!(routes.iter().filter(|r| *r == "::/0").count(), 1);
    }
}

#[test]
fn ipv6_options_without_an_address_are_left_out_with_a_warning() {
    for (pushed, local, warning) in [
        ("", false, None),
        (",route-ipv6 fd00:9::/64", false, Some("no IPv6 address")),
        (
            ",dhcp-option DNS fd00:9::53",
            false,
            Some("no IPv6 address"),
        ),
        (",redirect-gateway ipv6", false, Some("no IPv6 address")),
        ("", true, Some("redirect_gateway_ipv6 has no effect")),
    ] {
        let (addresses, routes, dns, warnings) = ipv6_of(pushed, &client(local));
        assert!(
            addresses.is_empty() && routes.is_empty() && dns.is_empty(),
            "{pushed}"
        );
        match warning {
            Some(w) => assert!(warnings.len() == 1 && warnings[0].contains(w), "{pushed}"),
            None => assert!(warnings.is_empty(), "{warnings:?}"),
        }
    }
}

#[test]
fn ipv6_needs_an_mtu_of_1280() {
    for (mtu, carried) in [(1279, false), (1280, true)] {
        let push = format!("{PUSH_REPLY}{PUSH_IPV6},dhcp-option DNS fd00:9::53")
            .replace("tun-mtu 1500", &format!("tun-mtu {mtu}"));
        let push = crate::push::parse(&push).unwrap();
        assert_eq!(push.tun_mtu, Some(mtu));
        let (c, warnings) = tunnel_config(&push, &client(false)).unwrap();
        assert_eq!(c.addresses.len() == 2, carried);
        assert_eq!(c.routes.iter().any(|r| r.addr().is_ipv6()), carried);
        assert_eq!(c.dns.iter().any(IpAddr::is_ipv6), carried);
        assert_eq!(warnings.is_empty(), carried, "{warnings:?}");
    }
}

/// Both families cross in one tunnel. An IPv6 packet to an unrouted destination or from
/// an address that is not ours never reaches the server.
#[tokio::test]
async fn both_families_cross_and_the_filters_hold_for_ipv6() {
    let pki = Pki::new();
    let (addr, obs) = spawn_server(
        &pki,
        format!("{PUSH_REPLY}{PUSH_IPV6}"),
        Behavior::default(),
    )
    .await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let mut t = engine(&pki, addr).connect(ctx).await.unwrap();
    for refused in [
        ip6(ME6, "2001:db8::1", 60),
        ip6("fd00:8::3", "fd00:9::1", 60),
        ip6(ME6, "ff02::1", 60),
    ] {
        t.packets.tx.send(refused.into()).await.unwrap();
    }
    echo6(&mut t.packets, "fd00:9::1", 1500).await;
    echo(&mut t.packets, ME).await;
    echo6(&mut t.packets, "fd00:8::1", 40).await;
    assert_eq!(
        obs.lock().unwrap().data_packets,
        [
            ip6(ME6, "fd00:9::1", 1500),
            ip(ME, SERVER, 60),
            ip6(ME6, "fd00:8::1", 40)
        ]
    );
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// A server that pushes no IPv6 address: an IPv6 packet leaves in no case.
#[tokio::test]
async fn a_tunnel_without_ipv6_sends_no_ipv6_packet() {
    let pki = Pki::new();
    let push = format!("{PUSH_REPLY},route-ipv6 fd00:9::/64");
    let (addr, obs) = spawn_server(&pki, push, Behavior::default()).await;
    let (ctx, cancel, mut events) = ctx(Duration::from_secs(10));
    let mut t = engine(&pki, addr).connect(ctx).await.unwrap();
    let packet = ip6(ME6, "fd00:9::1", 60);
    t.packets.tx.send(packet.into()).await.unwrap();
    echo(&mut t.packets, ME).await;
    assert_eq!(obs.lock().unwrap().data_packets, [ip(ME, SERVER, 60)]);
    assert!(drain_events(&mut events).iter().any(|e| matches!(
        e,
        SessionEvent::Warning(w) if w.contains("no IPv6 address")
    )));
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn both_families_survive_a_renegotiation_and_a_rebind() {
    let pki = Pki::new();
    let push = format!("{PUSH_REPLY}{PUSH_IPV6}");
    let behavior = Behavior {
        renegotiate: true,
        ..Behavior::default()
    };
    let (addr, obs) = spawn_server(&pki, push.clone(), behavior).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let mut t = engine(&pki, addr).connect(ctx).await.unwrap();
    let started = Instant::now();
    while obs.lock().unwrap().data_key_ids.last() != Some(&1) {
        assert!(started.elapsed() < Duration::from_secs(10), "no new key");
        echo(&mut t.packets, ME).await;
        echo6(&mut t.packets, "fd00:9::1", 60).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cancel.cancel();
    t.driver.await.unwrap().unwrap();

    let (addr, exit, _) = spawn_reconnecting_server(&pki, vec![push]).await;
    let (session, mut generations) = connect_managed(&pki, addr).await;
    let mut first = generations.recv().await.unwrap();
    echo6(&mut first, "fd00:9::1", 60).await;
    exit.notify_one();
    let mut second = tokio::time::timeout(Duration::from_secs(10), generations.recv())
        .await
        .expect("no second generation")
        .unwrap();
    echo6(&mut second, "fd00:9::1", 60).await;
    echo(&mut second, ME).await;
    session.disconnect().await.unwrap();
}
