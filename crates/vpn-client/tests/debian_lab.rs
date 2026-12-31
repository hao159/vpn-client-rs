//! Live interop tests against stock VPN servers on Debian, one server per host
//! (`scripts/interop/debian-lab`).
//!
//! Every test is ignored and needs `VPNRS_DEBIAN_PROFILES`, the directory that
//! `lab.sh profiles` writes, and `VPNRS_DEBIAN_SSH_CONFIG`. A test passes only after real
//! traffic crossed the tunnel. The modules use different servers, so they can run at the
//! same time; within a module, run one test at a time.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::time::{sleep, timeout};
use vpn_client::{
    ConnectConfig, ConnectOptions, RecoveryPolicy, RecoveryStop, Session, SessionEvent,
    SessionState, VpnClient,
};

#[path = "support/lab_traffic.rs"]
#[allow(dead_code, reason = "each lab uses its own part")]
mod lab_traffic;
use lab_traffic::*;

const PROFILES_ENV: &str = "VPNRS_DEBIAN_PROFILES";
const SSH_CONFIG_ENV: &str = "VPNRS_DEBIAN_SSH_CONFIG";
/// The private LAN target behind every server: echo on 7, HTTP on 80, DNS on 53.
const TARGET: Ipv4Addr = Ipv4Addr::new(172, 30, 54, 10);
const TARGET_NAME: &str = "target-eth2.vpnrs.test";
const TARGET_BODY: &str = "vpnrs-lab-target";
/// Servers' management network, which no tunnel may reach.
const MANAGEMENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 222, 1, 240)), 22);

/// The full traffic suite, no legacy mechanism in use, and no way to the management LAN.
async fn modern_suite(profile: &str) {
    split_suite(profile).await;
    assert_eq!(legacy_warnings(profile).await, []);
    let session = connect(profile).await;
    assert_unrouted(&session, MANAGEMENT).await;
    session.disconnect().await.expect("disconnect");
}

async fn rebinding(profile: &str) -> Session {
    rebinding_with(profile, ConnectOptions::default()).await
}

async fn rebinding_with(profile: &str, options: ConnectOptions) -> Session {
    tracing();
    let session = VpnClient::new()
        .connect_rebinding(config(profile), options)
        .await
        .unwrap_or_else(|e| panic!("connect {profile}: {e}"));
    assert_lan_traffic(&session, profile).await;
    session
}

/// The same session carries traffic again within `limit`.
async fn assert_recovers(session: &mut Session, limit: Duration) {
    let mut events = session.take_events();
    let started = Instant::now();
    while tcp_echo(session, b"after\n").await.is_err() {
        if started.elapsed() >= limit || session.state() == SessionState::Failed {
            while let Some(Ok(event)) = events.as_mut().map(|e| e.try_recv()) {
                println!("{event:?}");
            }
            panic!(
                "no traffic after {:?}; state {:?}",
                started.elapsed(),
                session.state()
            );
        }
        sleep(Duration::from_secs(1)).await;
    }
    println!("traffic again after {:?}", started.elapsed());
    assert_lan_traffic(session, "recovered").await;
    assert_eq!(session.state(), SessionState::Connected);
}

/// Moves the pool in the server file `file` to its other half, then runs `restart`.
fn move_pool(host: &str, file: &str, net: &str, restart: &str) {
    let (low, high) = (
        format!("{net}.10,{net}.100"),
        format!("{net}.101,{net}.200"),
    );
    let dash = |s: &str| s.replace(',', "-");
    lab(
        host,
        &format!(
            "sudo sed -i -e 's/{low}/POOL,/; s/{high}/{low}/; s/POOL,/{high}/' \
             -e 's/{0}/POOL-/; s/{1}/{0}/; s/POOL-/{1}/' {file} && {restart}",
            dash(&low),
            dash(&high)
        ),
    );
}

/// `cut` makes the server forget the client, which then gets another address. By default
/// that ends the session with a reason; with the opt-in the session goes on with it.
async fn changed_address(profile: &str, cut: fn()) {
    let mut session = rebinding(profile).await;
    let mut events = session.take_events().expect("events");
    cut();
    let reason = timeout(Duration::from_secs(120), async {
        loop {
            if let Some(SessionEvent::Warning(text)) = events.recv().await
                && text.contains("configuration changed")
            {
                break text;
            }
        }
    })
    .await
    .expect("the changed address was not reported");
    println!("without the opt-in: {reason}");
    assert_eq!(session.state(), SessionState::Failed);
    let _ = session.disconnect().await;

    let mut options = ConnectOptions::default();
    options.session.accept_new_tunnel_config = true;
    let mut session = rebinding_with(profile, options).await;
    let mut events = session.take_events().expect("events");
    let old = session.tunnel_config().addresses.clone();
    cut();
    timeout(Duration::from_secs(120), async {
        while !matches!(
            events.recv().await.expect("event"),
            SessionEvent::TunnelConfigChanged { .. }
        ) {}
    })
    .await
    .expect("no reconnect with a new address");
    assert_recovers(&mut session, Duration::from_secs(20)).await;
    let new = session.tunnel_config().addresses.clone();
    println!("with the opt-in: {old:?} -> {new:?}");
    session.disconnect().await.expect("disconnect");
}

mod wireguard {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn idle_session_stays_up() {
        idle("wg", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn split_tunnel_carries_traffic() {
        modern_suite("wg").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn preshared_key_carries_traffic() {
        modern_suite("wg-psk").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn wrong_preshared_key_and_unknown_key_are_refused() {
        refused(&["wg-wrong-psk", "wg-unknown-key"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn two_peers_at_once() {
        let (a, b) = tokio::join!(connect("wg"), connect("wg-psk"));
        tokio::join!(assert_lan_traffic(&a, "a"), assert_lan_traffic(&b, "b"));
        a.disconnect().await.expect("disconnect a");
        assert_lan_traffic(&b, "b-after-a").await;
        b.disconnect().await.expect("disconnect b");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_server_restart() {
        let mut session = rebinding("wg").await;
        lab("vpn-wireguard", "sudo systemctl restart wg-quick@wg-vpnrs");
        assert_recovers(&mut session, Duration::from_secs(60)).await;
        session.disconnect().await.expect("disconnect");
    }
}

#[cfg(feature = "openvpn")]
mod openvpn {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn idle_session_stays_up() {
        idle("ovpn-cert", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn client_certificate_over_tls13_carries_traffic() {
        modern_suite("ovpn-cert").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn password_with_tls_crypt_carries_traffic() {
        modern_suite("ovpn-password").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn certificate_and_password_with_tls_auth_over_tls12_carry_traffic() {
        modern_suite("ovpn-tls12").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn a_pushed_full_tunnel_carries_traffic() {
        // The server names no network, so the target is reached by the default route alone.
        tunnel_suite("ovpn-full", true).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn bad_logins_and_unproven_servers_are_refused() {
        refused(&[
            "ovpn-wrong-password",
            "ovpn-rogue-client",
            "ovpn-expired-client",
            "ovpn-rogue-ca",
            "ovpn-wrong-name",
            "ovpn-no-tls-crypt",
        ])
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_server_restart() {
        let mut session = rebinding("ovpn-password").await;
        lab(
            "vpn-openvpn",
            "sudo systemctl restart openvpn-server@vpnrs-password",
        );
        assert_recovers(&mut session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }

    /// Sends echoes for `seconds`, so that several renegotiations fall inside them.
    async fn renegotiates_under_traffic(profile: &str, seconds: u64) {
        let session = connect(profile).await;
        let (mut tcp, mut lost) = (0, 0);
        let end = Instant::now() + Duration::from_secs(seconds);
        while Instant::now() < end {
            tcp_echo(&session, &[7; 20_000])
                .await
                .unwrap_or_else(|e| panic!("{profile}: tcp echo {tcp}: {e}"));
            tcp += 1;
            lost += udp_echo_within(&session, b"datagram", 3)
                .await
                .unwrap_or_else(|e| panic!("{profile}: {e}"));
            sleep(Duration::from_millis(200)).await;
        }
        println!("{profile}: {tcp} TCP echoes, {lost} datagrams lost");
        assert_eq!(session.state(), SessionState::Connected);
        assert_lan_traffic(&session, "renegotiated").await;
        session.disconnect().await.expect("disconnect");
    }

    /// The servers of these two profiles renegotiate every minute.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; takes three minutes"]
    async fn renegotiations_do_not_disturb_traffic_over_either_transport() {
        tokio::join!(
            renegotiates_under_traffic("ovpn-rekey", 190),
            renegotiates_under_traffic("ovpn-tcp-rekey", 190)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn over_tcp_with_a_certificate_carries_traffic() {
        modern_suite("ovpn-tcp").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn over_tcp_with_a_password_and_tls_crypt_carries_traffic() {
        modern_suite("ovpn-tcp-password").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn idle_session_over_tcp_stays_up() {
        idle("ovpn-tcp", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn clients_over_tcp_and_udp_do_not_disturb_each_other() {
        let profiles = [
            "ovpn-tcp",
            "ovpn-tcp-password",
            "ovpn-cert",
            "ovpn-password",
        ];
        let [a, b, c, d] = profiles.map(connect);
        let (a, b, c, d) = tokio::join!(a, b, c, d);
        let bulk = vec![0x5a; 1024 * 1024];
        let (ra, rb, rc, rd) = tokio::join!(
            tcp_echo(&a, &bulk),
            tcp_echo(&b, &bulk),
            tcp_echo(&c, &bulk),
            tcp_echo(&d, &bulk)
        );
        assert_eq!([ra, rb, rc, rd], [Ok(()), Ok(()), Ok(()), Ok(())]);
        a.disconnect().await.expect("disconnect");
        assert_lan_traffic(&b, "after another client left").await;
        for s in [b, c, d] {
            s.disconnect().await.expect("disconnect");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn over_tcp_survives_a_server_restart() {
        let mut session = rebinding("ovpn-tcp-password").await;
        let unit = "openvpn-server@vpnrs-tcp-password";
        lab("vpn-openvpn", &format!("sudo systemctl restart {unit}"));
        assert_recovers(&mut session, Duration::from_secs(60)).await;
        lab(
            "vpn-openvpn",
            &format!("sudo systemctl kill -s KILL {unit}; sudo systemctl restart {unit}"),
        );
        assert_recovers(&mut session, Duration::from_secs(60)).await;
        session.disconnect().await.expect("disconnect");
    }

    /// The server's address family is IPv6. The lab has no IPv6 route from every host, so
    /// this runs where one exists.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab and IPv6 to it"]
    async fn over_tcp_and_ipv6_carries_traffic() {
        modern_suite("ovpn-tcp6").await;
    }
}

#[cfg(feature = "ipsec")]
mod strongswan {
    use super::*;
    use vpn_client::LegacyMechanism;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn idle_session_stays_up() {
        idle("ike-tls-alice", 45).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn eap_mschapv2_carries_traffic() {
        modern_suite("ike-mschapv2").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn eap_tls_carries_traffic() {
        modern_suite("ike-tls-alice").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn pre_shared_key_carries_traffic_and_is_reported() {
        split_suite("ike-psk").await;
        assert_eq!(
            legacy_warnings("ike-psk").await,
            [LegacyMechanism::IkePresharedKey]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn bad_logins_and_unproven_gateways_are_refused() {
        refused(&[
            "ike-wrong-password",
            "ike-rogue-ca",
            "ike-wrong-id",
            "ike-tls-mallory",
            "ike-tls-expired",
            "ike-psk-wrong",
        ])
        .await;
    }

    /// The gateway replaces the ESP and then the IKE SA while echoes run.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn gateway_rekeys_do_not_disturb_traffic() {
        let session = connect("ike-mschapv2").await;
        for what in ["--child net", "--ike vpnrs-mschapv2", "--child net"] {
            lab(
                "vpn-strongswan",
                &format!("sudo swanctl --rekey {what} 2>/dev/null"),
            );
            for i in 0..10 {
                tcp_echo(&session, b"during a rekey\n")
                    .await
                    .unwrap_or_else(|e| panic!("echo {i} after {what}: {e}"));
                sleep(Duration::from_millis(300)).await;
            }
        }
        assert_lan_traffic(&session, "rekeyed").await;
        session.disconnect().await.expect("disconnect");
        let left = lab("vpn-strongswan", "sudo swanctl --list-sas 2>/dev/null");
        assert!(!left.contains("bob@vpnrs.test"), "the SA stayed: {left}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_deleted_sa_and_a_gateway_restart() {
        let mut session = rebinding("ike-mschapv2").await;
        lab(
            "vpn-strongswan",
            "sudo swanctl --terminate --ike vpnrs-mschapv2 2>/dev/null",
        );
        assert_recovers(&mut session, Duration::from_secs(60)).await;
        lab("vpn-strongswan", "sudo systemctl restart strongswan");
        assert_recovers(&mut session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }
}

#[cfg(feature = "ipsec")]
mod libreswan {
    use super::*;
    use vpn_client::LegacyMechanism;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn pre_shared_key_carries_traffic_and_is_reported() {
        split_suite("libreswan-psk").await;
        assert_eq!(
            legacy_warnings("libreswan-psk").await,
            [LegacyMechanism::IkePresharedKey]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn wrong_pre_shared_key_is_refused() {
        refused(&["libreswan-psk-wrong"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_gateway_restart() {
        let mut session = rebinding("libreswan-psk").await;
        lab("vpn-libreswan", "sudo systemctl restart ipsec");
        assert_recovers(&mut session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }
}

#[cfg(feature = "l2tp")]
mod l2tp {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn over_ikev2_carries_traffic() {
        split_suite("l2tp-ike2").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn over_ikev1_carries_traffic() {
        split_suite("l2tp-ike1").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn wrong_secrets_are_refused() {
        refused(&["l2tp-ike2-wrong-password", "l2tp-ike1-wrong-psk"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; drops every client"]
    async fn a_changed_address_after_lost_sas_needs_the_opt_in() {
        changed_address("l2tp-ike2", || {
            lab(
                "vpn-l2tp",
                "sudo swanctl --terminate --ike vpnrs-ike2 --force",
            );
        })
        .await;
    }
}

#[cfg(all(feature = "sstp", feature = "openvpn", feature = "l2tp"))]
mod softether {
    use super::*;
    use vpn_client::LegacyMechanism;

    const HOST: &str = "vpn-softether";

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn sstp_with_mschapv2_carries_traffic() {
        split_suite("softether-sstp").await;
        assert_eq!(
            legacy_warnings("softether-sstp").await,
            [LegacyMechanism::PppMschapv2]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn sstp_with_eap_tls_carries_traffic() {
        modern_suite("softether-sstp-tls").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn openvpn_carries_traffic_with_its_opt_in() {
        split_suite("softether-ovpn").await;
        assert_eq!(
            legacy_warnings("softether-ovpn").await,
            [LegacyMechanism::OpenVpnTls1PrfDataKeys]
        );
    }

    #[cfg(feature = "openvpn")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn openvpn_over_tcp_carries_traffic_with_its_opt_in() {
        split_suite("softether-ovpn-tcp").await;
        assert_eq!(
            legacy_warnings("softether-ovpn-tcp").await,
            [LegacyMechanism::OpenVpnTls1PrfDataKeys]
        );
    }

    /// The administrator disconnects every SSTP session, in order.
    const END_SESSIONS: &str = r#"sudo sh -c '
        app=/opt/vpnrs-softether; export LD_LIBRARY_PATH=$app
        v() { $app/vpncmd 127.0.0.1:5555 /SERVER /ADMINHUB:VPNRS /CMD "$@" \
            < /etc/vpnrs/softether-admin; }
        for s in $(v SessionList | sed -n "s/^Session Name *|\(SID-VPNRS-SSTP.*\)/\1/p"); do
            v SessionDisconnect $s > /dev/null && echo "$s"
        done'"#;

    /// An orderly close ends the session by default. A policy that allows it reconnects
    /// with a new login, also to a server that restarts, whether that one said goodbye or
    /// not.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn sstp_returns_after_an_orderly_close_only_when_asked() {
        for after_server_close in [false, true] {
            let mut policy = RecoveryPolicy::default();
            policy.after_server_close = after_server_close;
            let mut options = ConnectOptions::default();
            options.session.accept_new_tunnel_config = true;
            let mut session = VpnClient::new()
                .connect_with_recovery(config("softether-sstp"), options, policy)
                .await
                .expect("connect");
            assert_lan_traffic(&session, "before").await;
            let mut events = session.take_events().expect("events");
            let ended = lab(HOST, END_SESSIONS);
            assert!(ended.contains("SID-"), "no session to end: {ended:?}");
            let (mut lost, mut back, mut stopped) = (None, false, None);
            let _ = timeout(Duration::from_secs(120), async {
                while let Some(event) = events.recv().await {
                    println!("{event:?}");
                    match event {
                        SessionEvent::TunnelLost { reason } => lost = Some(reason),
                        SessionEvent::ReconnectStopped { cause, .. } => stopped = Some(cause),
                        SessionEvent::Reconnected { .. } => back = true,
                        _ => {}
                    }
                    if back || stopped.is_some() {
                        break;
                    }
                }
            })
            .await;
            if after_server_close {
                assert!(back && lost.is_some_and(|r| r.contains("server closed")));
                assert_recovers(&mut session, Duration::from_secs(30)).await;
                lab(HOST, "sudo systemctl restart vpnrs-softether");
                assert_recovers(&mut session, Duration::from_secs(90)).await;
            } else {
                assert_eq!((back, stopped), (false, Some(RecoveryStop::ServerClosed)));
                assert_eq!(session.state(), SessionState::Failed);
            }
            let _ = session.disconnect().await;
        }
    }

    /// SoftEther protects ESP with HMAC-MD5 or HMAC-SHA1 only, which this client never
    /// offers.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn l2tp_is_refused_for_want_of_a_strong_esp_proposal() {
        let errors = refused(&["softether-l2tp"]).await;
        assert!(errors[0].contains("NO-PROPOSAL-CHOSEN"), "{errors:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn bad_logins_and_unproven_servers_are_refused() {
        refused(&[
            "softether-sstp-wrong-password",
            "softether-sstp-rogue-ca",
            "softether-sstp-wrong-name",
            "softether-ovpn-no-opt-in",
            "softether-ovpn-wrong-password",
            "softether-l2tp-wrong-psk",
        ])
        .await;
    }

    /// A crash ends the TCP connection without a word; an orderly stop sends a disconnect,
    /// which the client takes as the server's decision and does not undo.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn a_changed_address_after_a_server_crash_needs_the_opt_in() {
        changed_address("softether-sstp", || {
            move_pool(
                HOST,
                "/etc/vpnrs/softether-dhcp.conf",
                "10.240.13",
                "sudo systemctl kill -s KILL vpnrs-softether",
            );
        })
        .await;
    }
}

/// IPv6 inside the tunnel, for the two engines that carry it.
mod ipv6 {
    use super::*;
    use std::net::Ipv6Addr;

    pub const TARGET6: Ipv6Addr = Ipv6Addr::new(0xfd54, 0x240, 0x54, 0, 0, 0, 0, 0x10);

    /// HTTP over TCP, a UDP echo at the tunnel MTU, and IPv4 beside them.
    pub async fn assert_dual_stack(session: &Session, label: &str) {
        assert_lan_traffic(session, label).await;
        let web = SocketAddr::new(TARGET6.into(), 80);
        let page = http_get(session, web, "[fd54:240:54::10]", "/").await;
        assert!(
            page.as_ref().is_ok_and(|p| p.contains(TARGET_BODY)),
            "{page:?}"
        );
        let echo = SocketAddr::new(TARGET6.into(), 7);
        let fits = vec![b'6'; usize::from(session.current_tunnel_config().mtu) - 48];
        for payload in [b"small".as_slice(), &fits] {
            let mut tries = 0;
            while !udp_echo_once(session, echo, payload, Duration::from_secs(2)).await {
                tries += 1;
                assert!(
                    tries < 6,
                    "{label}: no IPv6 echo of {} bytes",
                    payload.len()
                );
            }
        }
        assert_unrouted(session, "[2606:4700:4700::1111]:80".parse().unwrap()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn wireguard_carries_both_families() {
        let session = connect("wg6").await;
        assert_dual_stack(&session, "wg6").await;
        session.disconnect().await.expect("disconnect");
    }

    /// Several tries, because the path may lose a datagram.
    #[cfg(any(feature = "openvpn", feature = "ipsec"))]
    async fn echo6(session: &Session) -> bool {
        let echo = SocketAddr::new(TARGET6.into(), 7);
        for _ in 0..3 {
            if udp_echo_once(session, echo, b"six", Duration::from_secs(2)).await {
                return true;
            }
        }
        false
    }

    /// The target's DNS server sees a query from the tunnel's IPv6 address.
    #[cfg(any(feature = "openvpn", feature = "ipsec"))]
    async fn assert_dns_over_ipv6(session: &Session) {
        let config = session.current_tunnel_config();
        assert_eq!(config.dns, [IpAddr::V6(TARGET6)]);
        let name = format!("six-{}.vpnrs.test", nonce());
        let _ = session.resolve(&name).await; // NXDOMAIN is the expected answer.
        let own = config
            .addresses
            .iter()
            .find(|a| a.addr().is_ipv6())
            .expect("an IPv6 address")
            .addr();
        let log = lab(
            "lab-target",
            &format!("journalctl -u dnsmasq --since -2min --no-pager | grep -F '{name}' || true"),
        );
        assert!(log.contains(&format!("from {own}")), "{own}: {log:?}");
    }

    /// Both families, DNS over IPv6, and nothing changed on this host.
    #[cfg(any(feature = "openvpn", feature = "ipsec"))]
    async fn dual_stack_suite(profile: &str) {
        let before = host_snapshot();
        let session = connect(profile).await;
        assert_dual_stack(&session, profile).await;
        assert_dns_over_ipv6(&session).await;
        assert_eq!(before, host_snapshot(), "the host's network changed");
        session.disconnect().await.expect("disconnect");
        assert_eq!(before, host_snapshot(), "the host's network changed");
    }

    /// Echoes of both families for `seconds`; every one has to come back.
    #[cfg(feature = "openvpn")]
    async fn both_families_for(profile: &str, seconds: u64) {
        let session = connect(profile).await;
        let end = Instant::now() + Duration::from_secs(seconds);
        let mut rounds = 0;
        while Instant::now() < end {
            assert!(echo6(&session).await, "{profile}: IPv6 round {rounds}");
            tcp_echo(&session, &[7; 20_000])
                .await
                .unwrap_or_else(|e| panic!("{profile}: IPv4 round {rounds}: {e}"));
            rounds += 1;
            sleep(Duration::from_millis(200)).await;
        }
        println!("{profile}: {rounds} rounds");
        assert_dual_stack(&session, profile).await;
        assert_eq!(session.state(), SessionState::Connected);
        session.disconnect().await.expect("disconnect");
    }

    #[cfg(feature = "openvpn")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn openvpn_carries_both_families_over_either_transport() {
        dual_stack_suite("ovpn-dual").await;
        dual_stack_suite("ovpn-tcp-dual").await;
    }

    /// The server names no IPv6 network, so the default route alone leads to the target.
    #[cfg(feature = "openvpn")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn openvpn_takes_a_pushed_ipv6_default_route() {
        let session = connect("ovpn-full6").await;
        let routes = &session.tunnel_config().routes;
        let has = |net: &str| routes.contains(&net.parse().unwrap());
        assert!(has("::/0") && !has("0.0.0.0/0"), "{routes:?}");
        assert_dual_stack(&session, "ovpn-full6").await;
        session.disconnect().await.expect("disconnect");
    }

    /// The servers renegotiate every minute.
    #[cfg(feature = "openvpn")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; takes more than two minutes"]
    async fn openvpn_renegotiations_keep_both_families() {
        tokio::join!(
            both_families_for("ovpn-dual", 130),
            both_families_for("ovpn-tcp-dual", 130)
        );
    }

    #[cfg(feature = "openvpn")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn openvpn_brings_both_families_back_after_a_server_restart() {
        let mut session = rebinding("ovpn-dual").await;
        lab(
            "vpn-openvpn",
            "sudo systemctl restart openvpn-server@vpnrs-dual",
        );
        assert_recovers(&mut session, Duration::from_secs(120)).await;
        assert_dual_stack(&session, "ovpn-dual").await;
        session.disconnect().await.expect("disconnect");
    }

    #[cfg(feature = "ipsec")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn ikev2_carries_both_families() {
        dual_stack_suite("ike-dual").await;
        // Without the setting the same login stays IPv4 only.
        let ConnectConfig::Ipsec(mut only4) = config("ike-dual") else {
            panic!("an IPsec profile")
        };
        only4.ipv6 = false;
        let session = VpnClient::new()
            .connect(
                ConnectConfig::Ipsec(only4),
                one_attempt(Duration::from_secs(20)),
            )
            .await
            .expect("connect without ipv6");
        assert_eq!(session.tunnel_config().addresses.len(), 1);
        tcp_echo(&session, b"four\n").await.expect("IPv4 echo");
        assert!(!echo6(&session).await, "IPv6 without asking for it");
        session.disconnect().await.expect("disconnect");
    }

    /// The gateway replaces the ESP and then the IKE SA while echoes of both families run.
    #[cfg(feature = "ipsec")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn ikev2_rekeys_keep_both_families() {
        let session = connect("ike-dual").await;
        for what in ["--child net", "--ike vpnrs-dual", "--child net"] {
            lab(
                "vpn-strongswan",
                &format!("sudo swanctl --rekey {what} 2>/dev/null"),
            );
            for i in 0..10 {
                assert!(echo6(&session).await, "IPv6 echo {i} after {what}");
                tcp_echo(&session, b"during a rekey\n")
                    .await
                    .unwrap_or_else(|e| panic!("IPv4 echo {i} after {what}: {e}"));
                sleep(Duration::from_millis(300)).await;
            }
        }
        assert_dual_stack(&session, "rekeyed").await;
        session.disconnect().await.expect("disconnect");
        let left = lab("vpn-strongswan", "sudo swanctl --list-sas 2>/dev/null");
        assert!(!left.contains("dual@vpnrs.test"), "the SA stayed: {left}");
    }

    #[cfg(feature = "ipsec")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn ikev2_brings_both_families_back_after_a_gateway_restart() {
        let mut session = rebinding("ike-dual").await;
        lab("vpn-strongswan", "sudo systemctl restart strongswan");
        assert_recovers(&mut session, Duration::from_secs(120)).await;
        assert_dual_stack(&session, "ike-dual").await;
        session.disconnect().await.expect("disconnect");
    }

    #[cfg(feature = "ipsec")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn gateways_without_ipv6_narrow_the_request() {
        for profile in ["ike-mschapv2", "libreswan-psk"] {
            ipv6_request_is_narrowed(profile).await;
        }
    }
}

/// Every server at once, and what is left when they are gone.
#[cfg(all(
    feature = "openvpn",
    feature = "ipsec",
    feature = "l2tp",
    feature = "sstp"
))]
mod together {
    use super::*;

    const PROFILES: [&str; 11] = [
        "wg",
        "wg-psk",
        "ovpn-cert",
        "ovpn-password",
        "ovpn-tls12",
        "ike-mschapv2",
        "ike-tls-alice",
        "libreswan-psk",
        "l2tp-ike2",
        "softether-sstp",
        "softether-ovpn",
    ];

    fn seconds(name: &str, default: u64) -> u64 {
        std::env::var(name).map_or(default, |v| v.parse().expect(name))
    }

    /// Open files, threads and resident memory in KiB of this process.
    #[cfg(target_os = "macos")]
    fn resources() -> (usize, usize, usize) {
        let files = std::fs::read_dir("/dev/fd").unwrap().count();
        let ps = |args: &[&str]| {
            let pid = std::process::id().to_string();
            let out = std::process::Command::new("ps")
                .args(args)
                .args(["-p", &pid])
                .output()
                .expect("run ps");
            assert!(out.status.success(), "ps failed");
            String::from_utf8(out.stdout).unwrap()
        };
        // `ps -M` prints a header and one line for each thread.
        let threads = ps(&["-M"]).lines().count() - 1;
        (files, threads, ps(&["-o", "rss="]).trim().parse().unwrap())
    }

    /// Open files, threads and resident memory in KiB of this process.
    #[cfg(not(target_os = "macos"))]
    fn resources() -> (usize, usize, usize) {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let field = |name: &str| {
            let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
            line.split_whitespace().next().unwrap().parse().unwrap()
        };
        let files = std::fs::read_dir("/proc/self/fd").unwrap().count();
        (files, field("Threads:"), field("VmRSS:"))
    }

    /// Eleven sessions carry traffic side by side for `VPNRS_SOAK_SECS` (default 40)
    /// without one reconnecting or mixing up its data.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn sessions_to_every_server_stay_independent() {
        let limit = Duration::from_secs(seconds("VPNRS_SOAK_SECS", 40));
        let mut tasks = tokio::task::JoinSet::new();
        let ready = std::sync::Arc::new(tokio::sync::Barrier::new(PROFILES.len()));
        for name in PROFILES {
            let ready = ready.clone();
            tasks.spawn(async move {
                let mut session = connect(name).await;
                let mut events = session.take_events().expect("events");
                assert_lan_traffic(&session, name).await;
                timeout(Duration::from_secs(60), ready.wait())
                    .await
                    .expect("another session did not connect");
                let started = Instant::now();
                let (mut tcp, mut udp, mut lost) = (0u32, 0u32, 0u32);
                while started.elapsed() < limit {
                    let mark = format!("{name}-{}\n", nonce());
                    let echo = tcp_echo(&session, mark.as_bytes()).await;
                    echo.unwrap_or_else(|e| panic!("{name} after {:?}: {e}", started.elapsed()));
                    tcp += 1;
                    let target = SocketAddr::new(TARGET.into(), 7);
                    udp += 1;
                    let wait = Duration::from_secs(2);
                    if !udp_echo_once(&session, target, mark.as_bytes(), wait).await {
                        lost += 1;
                    }
                    sleep(Duration::from_millis(200)).await;
                }
                assert_eq!(session.state(), SessionState::Connected, "{name}");
                while let Ok(event) = events.try_recv() {
                    assert!(
                        !matches!(
                            event,
                            SessionEvent::StateChanged(
                                SessionState::Reconnecting { .. } | SessionState::Failed
                            ) | SessionEvent::ConnectionExpired
                        ),
                        "{name}: {event:?}"
                    );
                }
                println!("{name}: {tcp} tcp, {udp} udp, {lost} lost");
                assert!(lost * 50 <= udp, "{name} lost {lost} of {udp} datagrams");
                session.disconnect().await.expect("disconnect");
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.expect("session");
        }
    }

    /// Repeated connects leave no socket, thread or growing memory behind.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn repeated_sessions_release_what_they_used() {
        let rounds = seconds("VPNRS_CYCLES", 12);
        let round = || async {
            let mut tasks = tokio::task::JoinSet::new();
            for name in PROFILES {
                tasks.spawn(async move {
                    let session = connect(name).await;
                    tcp_echo(&session, b"cycle\n").await.expect(name);
                    session.disconnect().await.expect("disconnect");
                });
            }
            while let Some(done) = tasks.join_next().await {
                done.expect("session");
            }
        };
        // The first rounds fill caches and start the runtime's threads.
        for _ in 0..3 {
            round().await;
        }
        sleep(Duration::from_secs(1)).await;
        let before = resources();
        for _ in 0..rounds {
            round().await;
        }
        sleep(Duration::from_secs(1)).await;
        let after = resources();
        println!(
            "files, threads, KiB: {before:?} -> {after:?} after {} sessions",
            rounds * PROFILES.len() as u64
        );
        assert!(
            after.0 <= before.0,
            "open files grew: {before:?} -> {after:?}"
        );
        assert!(
            after.1 <= before.1 + 2,
            "threads grew: {before:?} -> {after:?}"
        );
        assert!(
            after.2 < before.2 + 8 * 1024,
            "memory grew: {before:?} -> {after:?}"
        );
    }

    /// How one session copes with the path it is given; `path.sh` runs this behind
    /// `netem`. It must connect, keep the session and deliver every TCP byte.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; path.sh sets the profile and the path"]
    async fn one_session_over_the_given_path() {
        let name = std::env::var("VPNRS_PATH_PROFILE").expect("VPNRS_PATH_PROFILE");
        let started = Instant::now();
        let mut session = connect(&name).await;
        let connected = started.elapsed();
        let mut events = session.take_events().expect("events");
        let (target, mut lost) = (SocketAddr::new(TARGET.into(), 7), Vec::new());
        for i in 0..100u32 {
            let payload = [i.to_be_bytes().as_slice(), &[b'u'; 400]].concat();
            if !udp_echo_once(&session, target, &payload, Duration::from_secs(1)).await {
                lost.push(i);
            }
        }
        let bulk: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let started = Instant::now();
        tcp_echo(&session, &bulk).await.expect("bulk tcp");
        let bulk_time = started.elapsed();
        let mut reconnects = 0;
        while let Ok(event) = events.try_recv() {
            if let SessionEvent::StateChanged(SessionState::Reconnecting { .. }) = event {
                reconnects += 1;
            }
        }
        println!(
            "RESULT {name}: connect {connected:.2?}, udp lost {}/100, 256 KiB echo {bulk_time:.2?}, reconnects {reconnects}",
            lost.len()
        );
        println!("lost datagrams: {lost:?}");
        assert_eq!(session.state(), SessionState::Connected);
        session.disconnect().await.expect("disconnect");
    }

    /// Download rate of `VPNRS_PATH_PROFILE` in a release build.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; a measurement"]
    async fn download_rate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let name = std::env::var("VPNRS_PATH_PROFILE").expect("VPNRS_PATH_PROFILE");
        let session = connect(&name).await;
        let web = SocketAddr::new(TARGET.into(), 80);
        let mut stream = session.tcp_connect(web).await.expect("connect");
        let request = b"GET /vpnrs-64m HTTP/1.0\r\nHost: target\r\n\r\n";
        stream.write_all(request).await.expect("request");
        let (mut total, mut buf) = (0usize, vec![0u8; 64 * 1024]);
        let started = Instant::now();
        loop {
            match stream.read(&mut buf).await.expect("read") {
                0 => break,
                n => total += n,
            }
        }
        let secs = started.elapsed().as_secs_f64();
        println!(
            "RESULT {name}: {:.0} Mbit/s",
            total as f64 * 8.0 / secs / 1e6
        );
        assert!(total > 64 * 1024 * 1024);
        session.disconnect().await.expect("disconnect");
    }
}

/// Certificate revocation lists beside the CA, against the servers of three protocols.
mod revocation {
    use super::*;

    const SERVERS: [&str; 4] = ["ovpn", "ovpn-tcp", "ike", "softether-sstp"];

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn a_current_list_without_the_server_lets_it_in() {
        for server in SERVERS {
            let session = connect(&format!("{server}-crl")).await;
            assert_lan_traffic(&session, server).await;
            session.disconnect().await.expect("disconnect");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn a_revoked_server_and_a_stale_list_are_refused() {
        for (kind, reason) in [("revoked", "revoked"), ("stale", "expired")] {
            let names = SERVERS.map(|server| format!("{server}-{kind}"));
            for error in refused(&names.each_ref().map(String::as_str)).await {
                assert!(error.to_lowercase().contains(reason), "{error}");
            }
        }
    }
}

/// The stock openconnect client logs in on the server's host; the library gets the cookie.
#[cfg(feature = "anyconnect")]
mod ocserv {
    use super::*;
    use vpn_client::{AnyConnectConfig, ConnectConfig};

    fn cookie() -> Vec<u8> {
        lab("vpn-ocserv", "sudo vpnrs-ocserv-cookie")
            .trim()
            .as_bytes()
            .to_vec()
    }

    fn anyconnect(ca: &str, name: &str, cookie: Vec<u8>) -> AnyConnectConfig {
        let config = std::env::var(SSH_CONFIG_ENV).expect("ssh config");
        let out = ssh(&["-T", "-G", "-F", &config, "vpn-ocserv"]);
        let text = String::from_utf8(out.stdout).unwrap();
        let ip = text.lines().find_map(|l| l.strip_prefix("hostname "));
        let endpoint = SocketAddr::new(ip.unwrap().parse().unwrap(), 443);
        let pem = std::fs::read(profiles_dir().join(ca)).expect("CA");
        let der = {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            CertificateDer::from_pem_slice(&pem).expect("PEM").to_vec()
        };
        let routes = vec!["172.30.54.0/24".parse().unwrap()];
        AnyConnectConfig::new(endpoint, name, der, cookie, routes).expect("configuration")
    }

    async fn attempt(config: AnyConnectConfig) -> Result<Session, vpn_client::Error> {
        VpnClient::new()
            .connect(
                ConnectConfig::AnyConnect(config),
                one_attempt(Duration::from_secs(10)),
            )
            .await
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn carries_traffic() {
        let before = host_snapshot();
        let mut session = attempt(anyconnect("ca.pem", "vpn.vpnrs.test", cookie()))
            .await
            .expect("connect");
        print_events(&mut session);
        assert_lan_traffic(&session, "ocserv").await;
        assert_unrouted(&session, OUTSIDE).await;
        assert_unrouted(&session, MANAGEMENT).await;
        assert_mtu(&session).await;
        assert_dns_through_tunnel(&session).await;
        session.disconnect().await.expect("disconnect");
        assert_eq!(before, host_snapshot(), "the host changed");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn carries_both_families() {
        let config = anyconnect("ca.pem", "vpn.vpnrs.test", cookie())
            .with_ipv6_routes(vec!["fd54:240:54::/64".parse().unwrap()])
            .expect("IPv6 routes");
        let session = attempt(config).await.expect("connect");
        ipv6::assert_dual_stack(&session, "ocserv").await;
        session.disconnect().await.expect("disconnect");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab"]
    async fn bad_cookies_and_unproven_servers_are_refused() {
        for (label, config) in [
            (
                "made-up cookie",
                anyconnect("ca.pem", "vpn.vpnrs.test", b"AAAA".to_vec()),
            ),
            (
                "another CA",
                anyconnect("rogue-ca.pem", "vpn.vpnrs.test", cookie()),
            ),
            (
                "another name",
                anyconnect("ca.pem", "other.vpnrs.test", cookie()),
            ),
        ] {
            let error = attempt(config).await.err().expect(label);
            println!("{label}: {error}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Debian lab; restarts its server"]
    async fn survives_a_server_restart_with_fresh_cookies() {
        let config = anyconnect("ca.pem", "vpn.vpnrs.test", cookie())
            .with_cookie_refresh(|| async { tokio::task::spawn_blocking(cookie).await.ok() });
        // A stopping server says goodbye to some clients and just closes on others.
        let mut policy = RecoveryPolicy::default();
        policy.after_server_close = true;
        let mut session = VpnClient::new()
            .connect_with_recovery(
                ConnectConfig::AnyConnect(config),
                ConnectOptions::default(),
                policy,
            )
            .await
            .expect("connect");
        assert_lan_traffic(&session, "ocserv").await;
        lab("vpn-ocserv", "sudo systemctl restart ocserv");
        assert_recovers(&mut session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }
}
