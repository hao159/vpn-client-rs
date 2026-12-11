//! End-to-end checks of the `vpn-client` binary.

use std::process::Command;

fn vpn_client() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vpn-client"))
}

#[test]
fn cli_rejects_non_loopback_listen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = vpn_client()
        .arg("proxy")
        .arg("--profiles-dir")
        .arg(dir.path())
        .args(["--profile", "x"])
        .args(["--listen", "0.0.0.0:15432"])
        .args(["--remote", "10.0.0.1:1"])
        .output()
        .expect("run vpn-client");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("loopback"), "{stderr}");
}

#[test]
fn cli_rejects_out_of_range_max_connections() {
    for value in ["0", "18446744073709551615"] {
        let out = vpn_client()
            .arg("proxy")
            .args(["--profile", "x"])
            .args(["--listen", "127.0.0.1:15432"])
            .args(["--remote", "10.0.0.1:1"])
            .args(["--max-connections", value])
            .output()
            .expect("run vpn-client");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{value}: {stderr}");
        assert!(stderr.contains("--max-connections"), "{stderr}");
    }
}

#[test]
fn cli_profiles_list_sorted() {
    let dir = tempfile::tempdir().expect("tempdir");
    for name in ["b.toml", "a.toml", "notes.txt"] {
        std::fs::write(dir.path().join(name), "").expect("write file");
    }
    let out = vpn_client()
        .arg("--profiles-dir")
        .arg(dir.path())
        .args(["profiles", "list"])
        .output()
        .expect("run vpn-client");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "a\nb\n");
}

#[test]
fn cli_help_lists_every_subcommand() {
    let out = vpn_client().arg("--help").output().expect("run vpn-client");
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for command in ["profiles", "connect", "status", "disconnect", "proxy"] {
        assert!(
            help.lines().any(|l| l.trim_start().starts_with(command)),
            "{command} missing from:\n{help}"
        );
    }
    // The daemon is started by the other commands, not by users.
    assert!(
        !help.lines().any(|l| l.trim_start().starts_with("daemon")),
        "{help}"
    );
}

#[test]
fn cli_foreground_proxy_rejects_non_loopback_listen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = vpn_client()
        .arg("proxy")
        .arg("--foreground")
        .arg("--profiles-dir")
        .arg(dir.path())
        .args(["--profile", "x"])
        .args(["--listen", "0.0.0.0:15432"])
        .args(["--remote", "10.0.0.1:1"])
        .output()
        .expect("run vpn-client");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("loopback"), "{stderr}");
}
