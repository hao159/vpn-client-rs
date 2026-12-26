//! The control daemon through its real binary: start on demand, identity proof,
//! sessions keyed by (profiles dir, name), lifetime rules and attached proxies. Every
//! session talks to an in-process `TestPeer`, so the daemon runs production code.

mod support;

use std::time::Duration;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vpn_cli::control::{self, ControlError};
use vpn_cli::daemon::protocol::{ErrorClass, Request, Response};
use vpn_cli::daemon::{auth, transport};

const START: Duration = Duration::from_secs(10);

fn connected(response: Response) -> (String, bool) {
    match response {
        Response::Connected { session, already } => {
            assert_eq!(session.state, "connected");
            (session.session_id, already)
        }
        other => panic!("expected Connected, got {other:?}"),
    }
}

fn sessions(response: Response) -> Vec<vpn_cli::daemon::protocol::SessionInfo> {
    match response {
        Response::Sessions { sessions } => sessions,
        other => panic!("expected Sessions, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_starts_on_demand_and_proves_its_identity() {
    let run = private_dir();
    let mut guard = DaemonGuard::new(run.path());
    let response = ask(run.path(), &spawn_with(&[]), &Request::Status).await;
    assert!(sessions(response).is_empty());
    assert!(guard.record_pid().is_some(), "daemon wrote no pid file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(run.path().join(transport::PID_FILE))
            .expect("pid file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "pid file mode {mode:o}");
    }
    // A second client finds the same daemon instead of starting another.
    let pid = guard.record_pid();
    control::open(run.path())
        .await
        .expect("open running daemon");
    assert_eq!(daemon_pid(run.path()), pid);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_connects_of_one_profile_make_one_session_listed_by_status() {
    let run = private_dir();
    let profiles = private_dir();
    let _peer = peer_profile(profiles.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());
    let spawn = spawn_with(&[]);
    let request = Request::Connect {
        target: target(profiles.path(), "corp"),
    };
    let (a, b) = tokio::join!(
        ask(run.path(), &spawn, &request),
        ask(run.path(), &spawn, &request)
    );
    let (a, already_a) = connected(a);
    let (b, already_b) = connected(b);
    assert_eq!(a, b, "two sessions for one profile");
    assert!(
        already_a != already_b,
        "exactly one connect made the session"
    );

    let listed = sessions(ask(run.path(), &spawn, &Request::Status).await);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].profile, "corp");
    assert_eq!(listed[0].session_id, a);
    assert_eq!(listed[0].state, "connected");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_name_from_another_profiles_dir_is_refused() {
    let run = private_dir();
    let first = private_dir();
    let second = private_dir();
    let _peer = peer_profile(first.path(), "corp").await;
    let _other = peer_profile(second.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());
    let spawn = spawn_with(&[]);
    connected(
        ask(
            run.path(),
            &spawn,
            &Request::Connect {
                target: target(first.path(), "corp"),
            },
        )
        .await,
    );
    match ask(
        run.path(),
        &spawn,
        &Request::Connect {
            target: target(second.path(), "corp"),
        },
    )
    .await
    {
        Response::Error { class, message } => {
            assert_eq!(class, ErrorClass::Usage);
            assert!(message.contains("already connected from"), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A request naming a profile outside the profiles directory is a usage error, and the
/// daemon leaves no lock file for it.
#[tokio::test(flavor = "multi_thread")]
async fn the_daemon_refuses_a_traversing_profile_name_without_a_lock_file() {
    let run = private_dir();
    let profiles = private_dir();
    let _guard = DaemonGuard::new(run.path());
    let request = Request::Connect {
        target: target(profiles.path(), "../x"),
    };
    match ask(run.path(), &spawn_with(&[]), &request).await {
        Response::Error { class, message } => {
            assert_eq!(class, ErrorClass::Usage);
            assert!(message.contains("invalid profile name"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    let locks = std::fs::read_dir(run.path())
        .expect("read")
        .filter(|e| {
            e.as_ref()
                .is_ok_and(|e| e.file_name().to_string_lossy().starts_with("profile-"))
        })
        .count();
    assert_eq!(locks, 0, "a lock file was left for a refused name");
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_removes_the_session_and_a_second_disconnect_says_not_connected() {
    let run = private_dir();
    let profiles = private_dir();
    let _peer = peer_profile(profiles.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());
    let spawn = spawn_with(&[]);
    let corp = target(profiles.path(), "corp");
    connected(
        ask(
            run.path(),
            &spawn,
            &Request::Connect {
                target: corp.clone(),
            },
        )
        .await,
    );
    let disconnect = Request::Disconnect {
        target: Some(corp.clone()),
    };
    assert_eq!(
        ask(run.path(), &spawn, &disconnect).await,
        Response::Disconnected {
            profiles: vec!["corp".into()]
        }
    );
    assert!(sessions(ask(run.path(), &spawn, &Request::Status).await).is_empty());
    match ask(run.path(), &spawn, &disconnect).await {
        Response::Error { class, message } => {
            assert_eq!(class, ErrorClass::Runtime);
            assert_eq!(message, "not connected: corp");
        }
        other => panic!("expected not connected, got {other:?}"),
    }
    // The key is free again.
    connected(ask(run.path(), &spawn, &Request::Connect { target: corp }).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_daemon_exits_after_its_timeout() {
    let run = private_dir();
    let mut guard = DaemonGuard::new(run.path());
    let spawn = spawn_with(&[("VPNRS_DAEMON_IDLE_SECS", "2")]);
    sessions(ask(run.path(), &spawn, &Request::Status).await);
    let pid = guard.record_pid().expect("pid");
    assert!(
        wait_for(START, || !process_alive(pid)).await,
        "idle daemon still running"
    );
    assert!(daemon_pid(run.path()).is_none(), "pid file left behind");
}

/// A connect still running keeps the daemon from idling out, and a shutdown ends the
/// attempt promptly instead of adding a session after the table is drained.
#[tokio::test(flavor = "multi_thread")]
async fn an_in_flight_connect_keeps_the_daemon_from_idling_out() {
    let run = private_dir();
    let profiles = private_dir();
    let _silent = silent_profile(profiles.path(), "slow");
    let mut guard = DaemonGuard::new(run.path());
    let spawn = spawn_with(&[("VPNRS_DAEMON_IDLE_SECS", "1")]);
    let request = Request::Connect {
        target: target(profiles.path(), "slow"),
    };
    let dir = run.path().to_owned();
    let pending = {
        let spawn = spawn.clone();
        tokio::spawn(async move { ask(&dir, &spawn, &request).await })
    };
    assert!(
        wait_for(START, || daemon_pid(run.path()).is_some()).await,
        "daemon did not start"
    );
    let pid = guard.record_pid().expect("pid");

    // Three times the idle timeout, with the handshake still unanswered.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(process_alive(pid), "the daemon idled out during a connect");
    assert!(!pending.is_finished(), "the connect ended early");

    let stopped = ask(run.path(), &spawn, &Request::Shutdown).await;
    assert!(matches!(stopped, Response::ShuttingDown), "{stopped:?}");
    let answer = tokio::time::timeout(Duration::from_secs(10), pending)
        .await
        .expect("the connect outlived the shutdown")
        .expect("join");
    match answer {
        Response::Error { message, .. } => {
            assert!(message.contains("the daemon is stopping"), "{message}");
        }
        other => panic!("a session was made during shutdown: {other:?}"),
    }
    assert!(
        wait_for(START, || !process_alive(pid)).await,
        "the daemon did not stop"
    );
}

/// A daemon that cannot bind its endpoint exits with an error and leaves neither its
/// secret nor its pid file behind. Unix only: a directory where the socket goes makes
/// the bind fail.
#[cfg(unix)]
#[test]
fn a_daemon_that_cannot_bind_leaves_no_secret_or_pid_file() {
    let run = private_dir();
    let blocker = run.path().join(transport::SOCKET_FILE);
    std::fs::create_dir(&blocker).expect("mkdir");
    std::fs::write(blocker.join("keep"), b"").expect("write");
    let out = std::process::Command::new(exe())
        .arg("daemon")
        .env(transport::RUNTIME_DIR_ENV, run.path())
        .output()
        .expect("run daemon");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot listen on"),
        "{out:?}"
    );
    assert!(
        !auth::secret_path(run.path()).exists(),
        "secret left behind"
    );
    assert!(daemon_pid(run.path()).is_none(), "pid file left behind");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_daemon_exits_when_its_runtime_directory_is_deleted() {
    let run = private_dir();
    let dir = run.path().join("run");
    let mut guard = DaemonGuard::new(&dir);
    sessions(ask(&dir, &spawn_with(&[]), &Request::Status).await);
    let pid = guard.record_pid().expect("pid");
    std::fs::remove_dir_all(&dir).expect("delete runtime dir");
    assert!(
        wait_for(Duration::from_secs(15), || !process_alive(pid)).await,
        "daemon outlived its runtime directory"
    );
}

/// A daemon whose runtime directory is deleted and recreated, with a new daemon in it,
/// exits within its endpoint check and drops its session, and leaves the new daemon's
/// socket, secret and pid file in place. The profile it held then connects once through
/// the new daemon. Unix only: on Windows the new daemon cannot take the pipe name while
/// the old one holds it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_whose_runtime_directory_is_recreated_exits_and_leaves_the_new_endpoint_alone() {
    let run = private_dir();
    let profiles = private_dir();
    let _peer = peer_profile(profiles.path(), "corp").await;
    let dir = run.path().join("run");
    let mut guard = DaemonGuard::new(&dir);
    let spawn = spawn_with(&[("VPNRS_DAEMON_IDLE_SECS", "120")]);
    let connect = Request::Connect {
        target: target(profiles.path(), "corp"),
    };
    connected(ask(&dir, &spawn, &connect).await);
    let old = guard.record_pid().expect("old pid");

    std::fs::remove_dir_all(&dir).expect("delete runtime dir");
    sessions(ask(&dir, &spawn, &Request::Status).await);
    let new = guard.record_pid().expect("new pid");
    assert_ne!(old, new, "the old daemon answered in the new directory");

    assert!(
        wait_for(Duration::from_secs(15), || !process_alive(old)).await,
        "the old daemon outlived the replacement of its directory"
    );
    assert!(process_alive(new), "the new daemon stopped");
    assert_eq!(
        daemon_pid(&dir),
        Some(new),
        "the new daemon's pid file was removed"
    );
    assert!(
        dir.join(transport::SOCKET_FILE).exists(),
        "the new socket was removed"
    );
    assert!(
        auth::secret_path(&dir).exists(),
        "the new secret was removed"
    );

    let (_, already) = connected(ask(&dir, &spawn, &connect).await);
    assert!(
        !already,
        "the old daemon's session was reported by the new one"
    );
    let listed = sessions(ask(&dir, &spawn, &Request::Status).await);
    assert_eq!(listed.len(), 1, "{listed:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attached_proxy_relays_and_its_listener_closes_with_the_client() {
    let run = private_dir();
    let profiles = private_dir();
    let peer = peer_profile(profiles.path(), "corp").await;
    let _guard = DaemonGuard::new(run.path());
    let spawn = spawn_with(&[]);
    let mut control_stream = control::open_or_spawn(run.path(), &spawn)
        .await
        .expect("open");
    let response = control::request(
        &mut control_stream,
        &Request::ProxyAttach {
            target: target(profiles.path(), "corp"),
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: std::net::SocketAddr::from((vpn_wireguard::testing::PEER_ADDR, 7)),
            max_connections: 4.try_into().unwrap(),
        },
    )
    .await
    .expect("attach");
    let listen = match response {
        Response::ProxyListening { listen, .. } => listen,
        other => panic!("expected ProxyListening, got {other:?}"),
    };
    let mut tcp = tokio::net::TcpStream::connect(listen)
        .await
        .expect("connect");
    tcp.write_all(b"through the daemon").await.expect("write");
    let mut echoed = [0u8; 18];
    tokio::time::timeout(START, tcp.read_exact(&mut echoed))
        .await
        .expect("echo timed out")
        .expect("echo");
    assert_eq!(&echoed, b"through the daemon");
    drop(tcp);

    drop(control_stream);
    let mut closed = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(listen).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(closed, "listener outlived its client");
    // The proxy connected the profile itself, so detaching disconnected it.
    let mut empty = false;
    for _ in 0..100 {
        if sessions(ask(run.path(), &spawn, &Request::Status).await).is_empty() {
            empty = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(empty, "proxy-owned session outlived the proxy");
    drop(peer);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_that_cannot_prove_the_secret_is_refused() {
    let run = private_dir();
    // The secret file holds one secret; the impostor answers with another.
    auth::write_secret(run.path()).expect("secret");
    let listener = transport::bind(run.path()).expect("bind");
    let impostor = tokio::spawn(async move {
        loop {
            let Ok(mut stream) = listener.accept().await else {
                return;
            };
            let _ = auth::prove(&mut stream, &[9u8; auth::SECRET_LEN]).await;
        }
    });
    match control::open(run.path()).await {
        Err(ControlError::Identity(message)) => {
            assert!(message.contains("identity check"), "{message}");
        }
        other => panic!("expected an identity failure, got {:?}", other.map(drop)),
    }
    impostor.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn daemons_with_different_runtime_directories_run_side_by_side() {
    let first = private_dir();
    let second = private_dir();
    let mut guard_a = DaemonGuard::new(first.path());
    let mut guard_b = DaemonGuard::new(second.path());
    let spawn = spawn_with(&[]);
    sessions(ask(first.path(), &spawn, &Request::Status).await);
    sessions(ask(second.path(), &spawn, &Request::Status).await);
    let a = guard_a.record_pid().expect("pid a");
    let b = guard_b.record_pid().expect("pid b");
    assert_ne!(a, b);
    assert!(process_alive(a) && process_alive(b));
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_daemons_racing_on_one_directory_exactly_one_survives() {
    let run = private_dir();
    let mut guard = DaemonGuard::new(run.path());
    let start = || {
        std::process::Command::new(exe())
            .arg("daemon")
            .env(transport::RUNTIME_DIR_ENV, run.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn daemon")
    };
    let mut children = [start(), start()];
    let mut exited = Vec::new();
    let finished = wait_for(START, || {
        for (i, child) in children.iter_mut().enumerate() {
            if !exited.iter().any(|(j, _)| *j == i)
                && let Ok(Some(status)) = child.try_wait()
            {
                exited.push((i, status));
            }
        }
        !exited.is_empty() && daemon_pid(run.path()).is_some()
    })
    .await;
    assert!(
        finished,
        "no daemon lost the race, or the survivor wrote no pid"
    );
    assert_eq!(exited.len(), 1, "{exited:?}");
    assert!(
        exited[0].1.success(),
        "the loser must exit 0: {:?}",
        exited[0].1
    );
    let survivor = &children[1 - exited[0].0];
    assert_eq!(daemon_pid(run.path()), Some(survivor.id()));
    guard.record_pid();
    // The pid file is written before the endpoint is bound, so the survivor may not be
    // listening yet.
    let deadline = tokio::time::Instant::now() + START;
    loop {
        match control::open(run.path()).await {
            Ok(_) => break,
            Err(ControlError::NotRunning) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("the survivor proves the secret on file: {e}"),
        }
    }
}

/// A password prompt crosses the real control endpoint: the daemon (in this process,
/// with mock sessions from a configuration factory) relays it to the client that
/// connects, which answers it; `status` then names the session's protocol.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn a_password_prompt_is_relayed_over_the_control_endpoint() {
    use std::sync::{Arc, Mutex};

    use vpn_cli::control::{Answerer, PromptOutcome, PromptQuestion};
    use vpn_cli::daemon::{ConfigFactory, serve_with_factory};
    use vpn_client::{
        ConnectConfig, LegacyMechanism, MockBehavior, MockEngine, PromptRequest, TunnelConfig,
    };

    struct Password(Arc<Mutex<Vec<String>>>);
    impl Answerer for Password {
        fn answer(&self, question: &PromptQuestion) -> PromptOutcome {
            self.0.lock().unwrap().push(question.text.clone());
            PromptOutcome::Answer(zeroize::Zeroizing::new("s3cret-password".into()))
        }
    }

    let run = private_dir();
    let profiles = private_dir();
    let peers = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&peers);
    let factory: ConfigFactory = Arc::new(move |_: &std::path::Path, name: &str| {
        let (engine, peer) = MockEngine::new(MockBehavior {
            fail_first: 0,
            connect_delay: Duration::ZERO,
            tunnel: TunnelConfig {
                addresses: vec!["10.99.0.2/24".parse().unwrap()],
                dns: Vec::new(),
                mtu: 1420,
                routes: Vec::new(),
            },
            prompts: vec![PromptRequest::Secret {
                label: format!("Password for {name}"),
            }],
        });
        kept.lock().unwrap().push(peer);
        let engine = engine.using_legacy(&[LegacyMechanism::IkeV1]);
        Ok(ConnectConfig::Mock(engine))
    });
    let server = tokio::spawn(serve_with_factory(
        run.path().to_owned(),
        Duration::from_secs(60),
        factory,
    ));
    let deadline = tokio::time::Instant::now() + START;
    let mut stream = loop {
        match control::open(run.path()).await {
            Ok(stream) => break stream,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("the daemon never listened: {e}"),
        }
    };
    let asked = Arc::new(Mutex::new(Vec::new()));
    let request = Request::Connect {
        target: target(profiles.path(), "corp"),
    };
    let response =
        control::request_with_prompts(&mut stream, &request, "corp", Password(Arc::clone(&asked)))
            .await
            .expect("connect");
    let (_, already) = connected(response);
    assert!(!already);
    assert_eq!(
        *asked.lock().unwrap(),
        ["[vpn-client corp → mock] Password for corp: "]
    );
    let listed = sessions(ask(run.path(), &spawn_with(&[]), &Request::Status).await);
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].protocol.as_str(), listed[0].last_error.as_deref()),
        ("mock", None)
    );
    assert_eq!(listed[0].legacy_mechanisms, ["ikev1"]);

    ask(run.path(), &spawn_with(&[]), &Request::Shutdown).await;
    tokio::time::timeout(START, server)
        .await
        .expect("the daemon stops")
        .expect("join")
        .expect("served");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn clients_refuse_a_runtime_directory_others_can_enter() {
    use std::os::unix::fs::PermissionsExt;

    let run = private_dir();
    std::fs::set_permissions(run.path(), std::fs::Permissions::from_mode(0o711)).expect("chmod");
    match control::open(run.path()).await {
        Err(ControlError::Other(message)) => {
            assert!(message.contains("group/others"), "{message}");
        }
        other => panic!("expected a refusal, got {:?}", other.map(drop)),
    }
}
