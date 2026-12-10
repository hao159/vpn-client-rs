//! Leak-audit markers shared by the client's integration tests.
//!
//! `scripts/leak/audit.sh` traces a test with strace and applies its rules between the
//! `session-begin` and `session-end` opens; `endpoint/<ip:port>` names the only outside
//! destination the session may send to. The opens fail harmlessly; strace records their
//! paths.

/// Records one marker in the trace and on stderr.
pub fn audit(marker: &str) {
    eprintln!("AUDIT {marker}");
    let _ = std::fs::File::open(format!("/vpnrs-audit/{marker}"));
}
