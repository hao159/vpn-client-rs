//! Live handshake steps against the lab's strongSwan gateway, run by
//! `scripts/interop/run-m3.sh smoke|retry`. Ignored by default; they read the
//! `VPNRS_IPSEC_*` variables the fixture exports (`VPNRS_IPSEC_PASSWORD_FILE` is a path,
//! and the password itself is never printed).

use std::net::Ipv4Addr;
use std::time::Duration;

use vpn_ipsec::live::{HandshakeReport, handshake_then_delete};
use vpn_ipsec::{DEFAULT_DPD_INTERVAL, DEFAULT_MTU, EapPassword, IpsecConfig};

/// ECP_384, the group the retry variant's gateway insists on.
const ECP_384: u16 = 20;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

fn config() -> IpsecConfig {
    IpsecConfig {
        gateway: env("VPNRS_IPSEC_GATEWAY")
            .parse()
            .expect("VPNRS_IPSEC_GATEWAY is ip:port"),
        ca_pem: read(&env("VPNRS_IPSEC_CA")),
        gateway_id: env("VPNRS_IPSEC_GATEWAY_ID"),
        eap_identity: env("VPNRS_IPSEC_EAP_ID"),
        eap_password: EapPassword::new(
            read(&env("VPNRS_IPSEC_PASSWORD_FILE"))
                .trim_end()
                .to_owned(),
        ),
        mtu: DEFAULT_MTU,
        dpd_interval: DEFAULT_DPD_INTERVAL,
    }
}

fn expected_address() -> Ipv4Addr {
    let cidr = env("VPNRS_IPSEC_EXPECTED_ADDR");
    cidr.split('/')
        .next()
        .unwrap()
        .parse()
        .expect("VPNRS_IPSEC_EXPECTED_ADDR is a.b.c.d/32")
}

async fn handshake() -> HandshakeReport {
    let report = handshake_then_delete(&config(), Duration::from_secs(15))
        .await
        .unwrap_or_else(|e| panic!("handshake with the lab gateway failed: {e}"));
    println!(
        "handshake {} ms: address {}, dns {:?}, attempts {}, cookies {}, ke retry group {:?}",
        report.elapsed.as_millis(),
        report.address,
        report.dns,
        report.attempts,
        report.cookies,
        report.ke_retry_group,
    );
    assert_eq!(report.address, expected_address());
    assert!(report.elapsed < Duration::from_secs(14));
    report
}

/// Establishes an IKE SA with EAP-MSCHAPv2, checks the assigned address, then deletes it.
#[tokio::test]
#[ignore = "needs the lab strongSwan gateway (scripts/interop/run-m3.sh smoke)"]
async fn live_ipsec_handshake() {
    let report = handshake().await;
    assert_eq!(report.attempts, 1);
}

/// Against the retry variant: echoes a COOKIE and moves to ECP_384 on INVALID_KE_PAYLOAD.
#[tokio::test]
#[ignore = "needs the lab strongSwan retry gateway (scripts/interop/run-m3.sh retry)"]
async fn live_ipsec_retry() {
    let report = handshake().await;
    assert!(report.cookies >= 1, "no COOKIE was demanded");
    assert_eq!(report.ke_retry_group, Some(ECP_384));
}
