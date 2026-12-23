//! Revocation lists and CA validity through the whole engine.

use super::*;

fn engine_trusting(pki: &Pki, remote: SocketAddr, ca_pem: String) -> OpenVpnEngine {
    let mut config = config(pki, vec![remote.to_string()]);
    config.ca_pem = ca_pem;
    OpenVpnEngine::new(config).unwrap()
}

#[tokio::test]
async fn a_server_connects_only_while_its_ca_has_not_revoked_it() {
    let pki = Pki::new();
    for (crl, refusal) in [
        (pki.ca.crl(&[&pki.client], 5), None),
        (pki.ca.crl(&[&pki.server], 5), Some("Revoked")),
        (pki.ca.crl(&[], -1), Some("revocation list expired")),
    ] {
        let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
        let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
        let engine = engine_trusting(&pki, addr, format!("{}{crl}", pki.ca.pem));
        match (engine.connect(ctx).await, refusal) {
            (Ok(tunnel), None) => {
                cancel.cancel();
                tunnel.driver.await.unwrap().unwrap();
            }
            (Err(e), Some(why)) => assert!(e.to_string().contains(why), "{e}"),
            (Ok(_), Some(why)) => panic!("connected, expected {why}"),
            (Err(e), None) => panic!("{e}"),
        }
    }
}

#[tokio::test]
async fn an_expired_ca_is_named_in_the_error() {
    let mut pki = Pki::new();
    pki.ca = crate::tls::tests::TestCa::valid("ca", -10, -1);
    pki.server = pki.ca.server();
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, _cancel, _events) = ctx(Duration::from_secs(10));
    let engine = engine_trusting(&pki, addr, pki.ca.pem.clone());
    let error = engine.connect(ctx).await.err().expect("refused");
    assert!(
        error.to_string().contains("CA certificate has expired"),
        "{error}"
    );
}

#[test]
fn an_unusable_revocation_list_is_a_configuration_error() {
    let pki = Pki::new();
    let crl = pki
        .ca
        .crl(&[], 5)
        // The generator ends lines as the platform does.
        .replace("BEGIN X509 CRL-----", "BEGIN X509 CRL-----\nAAAA");
    let mut config = config(&pki, vec!["192.0.2.1:1194".into()]);
    config.ca_pem = format!("{}{crl}", pki.ca.pem);
    assert!(matches!(
        OpenVpnEngine::new(config),
        Err(VpnError::Config(why)) if why.contains("ca: certificate revocation list")
    ));
}
