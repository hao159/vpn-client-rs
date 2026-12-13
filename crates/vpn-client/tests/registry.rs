//! The protocol registry lists every compiled-in engine.

use vpn_core::ProtocolKind;

#[test]
fn protocols_lists_compiled_engines_in_order() {
    let kinds: Vec<ProtocolKind> = vpn_client::protocols().iter().map(|c| c.protocol).collect();
    let mut expected = vec![ProtocolKind::WireGuard];
    if cfg!(feature = "openvpn") {
        expected.push(ProtocolKind::OpenVpn);
    }
    if cfg!(feature = "ipsec") {
        expected.push(ProtocolKind::Ipsec);
    }
    if cfg!(feature = "fortissl") {
        expected.push(ProtocolKind::FortiSsl);
    }
    if cfg!(feature = "anyconnect") {
        expected.push(ProtocolKind::AnyConnect);
    }
    expected.push(ProtocolKind::Mock);
    assert_eq!(kinds, expected);
}
