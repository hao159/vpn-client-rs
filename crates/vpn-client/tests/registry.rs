//! The protocol registry lists every compiled-in engine.

use vpn_core::ProtocolKind;

#[test]
fn protocols_lists_compiled_engines() {
    let p = vpn_client::protocols();
    assert_eq!(p.len(), 2);
    assert!(matches!(p[0].protocol, ProtocolKind::WireGuard));
    assert!(matches!(p[1].protocol, ProtocolKind::Mock));
}
