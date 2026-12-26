//! The protocol registry lists every compiled-in engine and only those engines.
//! This target must also work with just one protocol and no default features.

use vpn_core::{OperatingMode, ProtocolKind};

#[test]
fn protocols_lists_compiled_engines_in_order() {
    let expected = [
        #[cfg(feature = "wireguard")]
        (ProtocolKind::WireGuard, true, false),
        #[cfg(feature = "openvpn")]
        (ProtocolKind::OpenVpn, false, true),
        #[cfg(feature = "ipsec")]
        (ProtocolKind::Ipsec, false, true),
        #[cfg(feature = "fortissl")]
        (ProtocolKind::FortiSsl, false, true),
        #[cfg(feature = "anyconnect")]
        (ProtocolKind::AnyConnect, true, false),
        #[cfg(feature = "sstp")]
        (ProtocolKind::Sstp, false, false),
        #[cfg(feature = "l2tp")]
        (ProtocolKind::L2tp, false, true),
        #[cfg(feature = "mock")]
        (ProtocolKind::Mock, true, false),
    ];
    let actual = vpn_client::protocols();
    assert_eq!(actual.len(), expected.len(), "{actual:?}");
    for (cap, (kind, ipv6, interactive)) in actual.iter().zip(expected) {
        assert_eq!(cap.protocol, kind);
        assert_eq!(cap.modes, [OperatingMode::Userspace], "{kind:?}");
        assert!(cap.ipv4, "{kind:?}");
        assert_eq!(cap.ipv6, ipv6, "{kind:?}");
        assert_eq!(cap.interactive_auth, interactive, "{kind:?}");
    }
}
