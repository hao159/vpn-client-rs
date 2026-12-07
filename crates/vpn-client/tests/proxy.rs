//! Loopback-only check shared by every local proxy.

use std::net::SocketAddr;

use vpn_client::proxy::ensure_loopback;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid socket address")
}

#[test]
fn ensure_loopback_accepts_loopback() {
    assert!(ensure_loopback(addr("127.0.0.1:1")).is_ok());
    assert!(ensure_loopback(addr("[::1]:1")).is_ok());
}

#[test]
fn ensure_loopback_rejects_other() {
    for s in ["0.0.0.0:1", "192.168.1.1:1"] {
        let err = ensure_loopback(addr(s)).expect_err("non-loopback accepted");
        assert!(err.to_string().contains("loopback"), "{s}: {err}");
    }
}
