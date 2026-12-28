//! Live interop tests against RRAS on Windows Server (`scripts/interop/windows-rras`).
//!
//! Every test is ignored and needs `VPNRS_WINDOWS_PROFILES`, the directory that
//! `lab.sh profiles` writes, and `VPNRS_WINDOWS_SSH_CONFIG`. Run one test at a time. RRAS
//! proves itself with a certificate or a pre-shared key, not both: `sstp::` runs with
//! either, `ikev2::` after `lab.sh provision` and `l2tp::` after
//! `lab.sh provision PreSharedKey`.
#![cfg(all(feature = "ipsec", feature = "sstp", feature = "l2tp"))]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::time::sleep;
use vpn_client::{ConnectOptions, LegacyMechanism, RecoveryPolicy, SessionState, VpnClient};

#[path = "support/lab_traffic.rs"]
#[allow(dead_code, reason = "each lab uses its own part")]
mod lab_traffic;
use lab_traffic::*;

const PROFILES_ENV: &str = "VPNRS_WINDOWS_PROFILES";
const SSH_CONFIG_ENV: &str = "VPNRS_WINDOWS_SSH_CONFIG";
const HOST: &str = "vpn-windows";
/// The private LAN target behind the server: echo on 7, HTTP on 80, DNS on 53.
const TARGET: Ipv4Addr = Ipv4Addr::new(172, 30, 54, 10);
const TARGET_NAME: &str = "target-eth2.vpnrs.test";
const TARGET_BODY: &str = "vpnrs-lab-target";
/// The server's management network, which no tunnel may reach.
const MANAGEMENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 222, 1, 240)), 22);

/// The full traffic suite, no way to the management LAN, and exactly these opt-ins used.
async fn suite(profile: &str, legacy: &[LegacyMechanism]) {
    split_suite(profile).await;
    assert_eq!(legacy_warnings(profile).await, legacy);
    let session = connect(profile).await;
    assert_unrouted(&session, MANAGEMENT).await;
    session.disconnect().await.expect("disconnect");
}

/// The same session carries traffic again after the service was restarted. RRAS can
/// stay silent for most of a minute, and closes SSTP in order, so the policy is that of an
/// application that wants to come back.
async fn survives_a_restart(profile: &str) {
    tracing();
    let mut policy = RecoveryPolicy::default();
    policy.after_server_close = true;
    let mut options = ConnectOptions::default();
    options.session.accept_new_tunnel_config = true;
    let mut session = VpnClient::new()
        .connect_with_recovery(config(profile), options, policy)
        .await
        .unwrap_or_else(|e| panic!("connect {profile}: {e}"));
    assert_lan_traffic(&session, profile).await;
    let mut events = session.take_events().expect("events");
    lab(
        HOST,
        "powershell -NoProfile -Command Restart-Service RemoteAccess -Force -WarningAction SilentlyContinue",
    );
    let started = Instant::now();
    while tcp_echo(&session, b"after\n").await.is_err() {
        if session.state() == SessionState::Failed || started.elapsed() > Duration::from_secs(180) {
            while let Ok(event) = events.try_recv() {
                println!("{event:?}");
            }
            panic!("no traffic after {:?}", started.elapsed());
        }
        sleep(Duration::from_secs(1)).await;
    }
    println!("{profile}: traffic again after {:?}", started.elapsed());
    assert_lan_traffic(&session, "recovered").await;
    session.disconnect().await.expect("disconnect");
}

mod sstp {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab"]
    async fn mschapv2_carries_traffic() {
        suite("sstp", &[LegacyMechanism::PppMschapv2]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab"]
    async fn bad_logins_and_unproven_servers_are_refused() {
        refused(&["sstp-wrong-password", "sstp-rogue-ca", "sstp-wrong-name"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab; restarts RRAS"]
    async fn survives_a_server_restart() {
        survives_a_restart("sstp").await;
    }
}

mod ikev2 {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab"]
    async fn eap_mschapv2_with_a_local_account_carries_traffic() {
        suite("ike", &[]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab"]
    async fn an_account_named_with_its_host_carries_traffic() {
        let session = connect("ike-host-name").await;
        assert_lan_traffic(&session, "ike-host-name").await;
        session.disconnect().await.expect("disconnect");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab"]
    async fn bad_logins_and_unproven_servers_are_refused() {
        refused(&["ike-wrong-password", "ike-rogue-ca", "ike-wrong-id"]).await;
    }

    /// One request a second for `VPNRS_REKEY_SECS` (default 60). RRAS replaces keys after
    /// `SALifeTimeSeconds`, at least 300; the log of `vpn_ipsec::driver` counts the rekeys.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab; shows rekeys only when it runs long enough"]
    async fn traffic_goes_on_across_rekeys() {
        let limit = std::env::var("VPNRS_REKEY_SECS").map_or(60, |s| s.parse().expect("seconds"));
        let session = connect("ike").await;
        let (started, mut sent) = (Instant::now(), 0);
        while started.elapsed() < Duration::from_secs(limit) {
            tcp_echo(&session, b"rekey\n")
                .await
                .unwrap_or_else(|e| panic!("after {:?}: {e}", started.elapsed()));
            sent += 1;
            sleep(Duration::from_secs(1)).await;
        }
        println!("{sent} requests, none failed");
        session.disconnect().await.expect("disconnect");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab; restarts RRAS"]
    async fn survives_a_server_restart() {
        survives_a_restart("ike").await;
    }
}

mod l2tp {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab with a pre-shared key"]
    async fn over_ikev1_carries_traffic() {
        suite(
            "l2tp",
            &[
                LegacyMechanism::IkeV1,
                LegacyMechanism::IkePresharedKey,
                LegacyMechanism::PppMschapv2,
            ],
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab with a pre-shared key"]
    async fn wrong_secrets_are_refused() {
        refused(&["l2tp-wrong-password", "l2tp-wrong-psk"]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the Windows lab with a pre-shared key; restarts RRAS"]
    async fn survives_a_server_restart() {
        survives_a_restart("l2tp").await;
    }
}
