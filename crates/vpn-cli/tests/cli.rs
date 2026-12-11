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

/// Every `vpn-client ... --help` block quoted in the CLI guide must match the binary's
/// output, and every subcommand must be quoted there.
#[test]
fn cli_help_matches_guide() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guide/cli.md");
    let guide = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n");
    let normalize = |text: &str| -> String {
        text.replace("\r\n", "\n")
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n")
            .trim()
            .to_owned()
    };
    let mut quoted = Vec::new();
    for block in guide.split("```text\n").skip(1) {
        let Some((body, _)) = block.split_once("```") else {
            panic!("unterminated code block in {}", path.display());
        };
        let Some((command, expected)) = body.split_once('\n') else {
            continue;
        };
        let Some(args) = command.strip_prefix("$ vpn-client ") else {
            continue;
        };
        if !args.ends_with("--help") {
            continue;
        }
        let out = vpn_client()
            .args(args.split_whitespace())
            .output()
            .expect("run vpn-client");
        assert!(out.status.success(), "vpn-client {args} failed");
        // clap names the binary after argv[0], which ends in `.exe` on Windows; the guide
        // uses the unix name.
        let actual = normalize(&String::from_utf8_lossy(&out.stdout))
            .replace("vpn-client.exe", "vpn-client");
        assert_eq!(
            normalize(expected),
            actual,
            "docs/guide/cli.md is out of date for `vpn-client {args}`: replace the block with the binary's output (right)"
        );
        quoted.push(args.to_owned());
    }
    for args in [
        "--help",
        "profiles list --help",
        "profiles import --help",
        "connect --help",
        "status --help",
        "disconnect --help",
        "proxy --help",
    ] {
        assert!(
            quoted.iter().any(|q| q == args),
            "docs/guide/cli.md quotes no `vpn-client {args}` block"
        );
    }
}
