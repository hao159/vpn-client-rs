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
use vpn_client::{ConnectOptions, Session, SessionEvent, SessionState, VpnClient};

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
        let ssh = std::env::var(SSH_CONFIG_ENV).expect("ssh config");
        let out = std::process::Command::new("ssh")
            .args(["-T", "-G", "-F", &ssh, "vpn-ocserv"])
            .output()
            .expect("ssh -G");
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
        let mut session = VpnClient::new()
            .connect_rebinding(ConnectConfig::AnyConnect(config), ConnectOptions::default())
            .await
            .expect("connect");
        assert_lan_traffic(&session, "ocserv").await;
        lab("vpn-ocserv", "sudo systemctl restart ocserv");
        assert_recovers(&mut session, Duration::from_secs(120)).await;
        session.disconnect().await.expect("disconnect");
    }
}
