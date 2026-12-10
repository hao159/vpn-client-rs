//! Windows-only properties of the control pipe (ADR 0010): its DACL grants only the
//! user and SYSTEM, a second server cannot join the name, clients allow only
//! identification-level impersonation, and the default runtime directory passes the
//! runtime-directory rule.

#![cfg(windows)]

mod support;

use std::io::{Read, Write};
use std::process::Command;

use interprocess::os::windows::named_pipe::{PipeListenerOptions, PipeMode, pipe_mode};
use support::*;
use vpn_cli::daemon::protocol::{Request, Response};
use vpn_cli::daemon::transport;

#[tokio::test(flavor = "multi_thread")]
async fn the_control_pipe_grants_only_the_user_and_system() {
    let run = private_dir();
    let _guard = DaemonGuard::new(run.path());
    assert!(matches!(
        ask(run.path(), &spawn_with(&[]), &Request::Status).await,
        Response::Sessions { .. }
    ));
    let name = transport::pipe_name(run.path()).expect("pipe name");
    let short = name.trim_start_matches(r"\\.\pipe\");
    // Full SIDs, not SDDL aliases: SDDL writes the built-in Administrator (the hosted
    // runner's user) as `LA`.
    let script = format!(
        "$c = New-Object System.IO.Pipes.NamedPipeClientStream('.', '{short}', \
         [System.IO.Pipes.PipeDirection]::InOut); $c.Connect(5000); \
         $acl = $c.GetAccessControl(); \
         'protected=' + $acl.AreAccessRulesProtected; \
         foreach ($r in $acl.GetAccessRules($true, $true, \
           [System.Security.Principal.SecurityIdentifier])) \
         {{ 'rule=' + $r.AccessControlType + ' ' + $r.IdentityReference.Value }}; \
         $c.Dispose()"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("run powershell");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{text} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let user = vpn_client::platform::current_user_sid_string().expect("sid");
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    assert!(
        lines.contains(&"protected=True"),
        "the DACL must be protected: {text}"
    );
    let rules: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("rule="))
        .collect();
    assert!(
        rules.contains(&format!("Allow {user}").as_str()),
        "no grant to the user: {text}"
    );
    for rule in &rules {
        assert!(
            *rule == format!("Allow {user}") || *rule == "Allow S-1-5-18",
            "unexpected rule {rule}: {text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_server_cannot_join_a_running_daemons_pipe() {
    let run = private_dir();
    let _guard = DaemonGuard::new(run.path());
    ask(run.path(), &spawn_with(&[]), &Request::Status).await;
    let err = transport::bind(run.path())
        .err()
        .expect("second first-instance pipe created");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_squatting_server_cannot_impersonate_the_client() {
    const ERROR_BAD_IMPERSONATION_LEVEL: i32 = 1346;

    let run = private_dir();
    let name = transport::pipe_name(run.path()).expect("pipe name");
    let squatter = PipeListenerOptions::new()
        .path(name.as_str())
        .mode(PipeMode::Bytes)
        .create_duplex::<pipe_mode::Bytes>()
        .expect("squat the pipe name");
    let probe = std::env::current_exe().expect("test binary path");
    let server = std::thread::spawn(move || {
        let mut stream = squatter.accept().expect("accept");
        // Impersonation needs data from the client first.
        let mut nonce = [0u8; 32];
        stream.read_exact(&mut nonce).expect("read nonce");
        let guard = stream
            .impersonate_client()
            .expect("identification is allowed");
        let opened = std::fs::File::open(&probe).map(drop);
        drop(guard);
        let _ = stream.write_all(&[0u8; 32]);
        opened
    });
    let mut client = transport::connect(run.path()).await.expect("connect");
    tokio::io::AsyncWriteExt::write_all(&mut client, &[1u8; 32])
        .await
        .expect("write nonce");
    let opened = server.join().expect("server thread");
    let err = opened.expect_err("the squatter acted as the client");
    assert_eq!(
        err.raw_os_error(),
        Some(ERROR_BAD_IMPERSONATION_LEVEL),
        "{err}"
    );
}

#[test]
fn the_default_runtime_directory_passes_the_rule() {
    let dir = transport::runtime_dir().expect("default runtime dir");
    assert!(
        dir.ends_with(r"vpn-client\run"),
        "unexpected default {}",
        dir.display()
    );
    transport::prepare_runtime_dir(&dir).expect("LOCALAPPDATA runtime dir refused");
}
