//! Remote failover within one connect attempt.

use super::*;

/// A localhost UDP port with nothing bound: sends to it draw ICMP port unreachable.
///
/// It lies below the ports the system hands out for port 0. One of those could go to the
/// server of another test before this one sends to it.
pub(super) async fn closed_port() -> SocketAddr {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = 20_000 + NEXT.fetch_add(1, Ordering::Relaxed) % 10_000;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if tokio::net::UdpSocket::bind(addr).await.is_ok() {
            return addr;
        }
    }
}

fn failover_engine(pki: &Pki, remotes: Vec<String>) -> OpenVpnEngine {
    OpenVpnEngine::new(config(pki, remotes)).unwrap()
}

/// The remotes named by the `RemoteSelected` events so far, and whether the handshake
/// completed after them.
fn selected(events: &mut mpsc::Receiver<SessionEvent>) -> (Vec<SocketAddr>, bool) {
    let mut remotes = Vec::new();
    let mut completed = false;
    for e in drain_events(events) {
        match e {
            SessionEvent::RemoteSelected { remote } => remotes.push(remote),
            SessionEvent::HandshakeCompleted => completed = true,
            _ => {}
        }
    }
    (remotes, completed)
}

/// The first remote swallows every packet; the second answers within the same attempt
/// once the first one's slice of the deadline is spent.
#[tokio::test]
async fn a_blackholed_first_remote_gives_way_to_the_second() {
    let pki = Pki::new();
    let hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hole_addr = hole.local_addr().unwrap();
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, cancel, mut events) = ctx(Duration::from_secs(10));
    let started = std::time::Instant::now();
    let t = failover_engine(&pki, vec![hole_addr.to_string(), addr.to_string()])
        .connect(ctx)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    // The first slice is max(3 s, 9.5 s / 2).
    assert!(
        elapsed >= Duration::from_secs(4) && elapsed < Duration::from_millis(9500),
        "{elapsed:?}"
    );
    assert_eq!(selected(&mut events), (vec![hole_addr, addr], true));
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
    drop(hole);
}

#[tokio::test]
async fn an_unresolvable_first_remote_gives_way_to_the_second() {
    let pki = Pki::new();
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, cancel, mut events) = ctx(Duration::from_secs(10));
    // `.invalid` never resolves (RFC 6761).
    let t = failover_engine(
        &pki,
        vec!["vpnrs-test.invalid:1194".into(), addr.to_string()],
    )
    .connect(ctx)
    .await
    .unwrap();
    assert_eq!(selected(&mut events), (vec![addr], true));
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// Seven closed ports, each left after two ICMP errors, then the live server: all
/// within one 15 s attempt.
#[tokio::test]
async fn eight_remotes_with_only_the_last_alive_connect_in_one_attempt() {
    let pki = Pki::new();
    let mut expected = Vec::with_capacity(8);
    for _ in 0..7 {
        expected.push(closed_port().await);
    }
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    expected.push(addr);
    let remotes = expected.iter().map(ToString::to_string).collect();
    let (ctx, cancel, mut events) = ctx(Duration::from_secs(15));
    let started = std::time::Instant::now();
    let t = failover_engine(&pki, remotes).connect(ctx).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(14),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(selected(&mut events), (expected, true));
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// Every remote down: the attempt ends early with a retryable error naming the last.
#[tokio::test]
async fn every_remote_down_is_a_retryable_error() {
    let pki = Pki::new();
    let (a, b) = (closed_port().await, closed_port().await);
    let (ctx, _cancel, mut events) = ctx(Duration::from_secs(10));
    let started = std::time::Instant::now();
    let err = failover_engine(&pki, vec![a.to_string(), b.to_string()])
        .connect(ctx)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&err, VpnError::Handshake(m) if m.contains(&b.to_string()) && m.contains("unreachable")),
        "{err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(selected(&mut events), (vec![a, b], false));
}

/// A refusal is the service's answer: the next remote is never tried.
#[tokio::test]
async fn a_refusal_on_the_first_remote_does_not_try_the_second() {
    let pki = Pki::new();
    let push = format!("{PUSH_REPLY},comp-lzo no");
    let (refusing, _) = spawn_server(&pki, push, Behavior::default()).await;
    let (healthy, healthy_obs) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, _cancel, mut events) = ctx(Duration::from_secs(10));
    let r = failover_engine(&pki, vec![refusing.to_string(), healthy.to_string()])
        .connect(ctx)
        .await;
    assert!(matches!(r, Err(VpnError::Rejected(_))), "{:?}", r.err());
    assert_eq!(healthy_obs.lock().unwrap().client_datagrams, 0);
    assert_eq!(selected(&mut events), (vec![refusing], false));
}

/// Seven remotes that swallow every packet use up the first attempt's 15 s budget
/// before the eighth is reached. The next attempt of the session's retry policy starts
/// past the remotes the first one tried, and connects.
#[tokio::test]
async fn later_attempts_reach_the_remotes_past_silent_ones() {
    let pki = Pki::new();
    let mut holes = Vec::new();
    let mut remotes = Vec::new();
    for _ in 0..7 {
        let hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        remotes.push(hole.local_addr().unwrap().to_string());
        holes.push(hole);
    }
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    remotes.push(addr.to_string());
    let opts = vpn_core::SessionOptions::default();
    assert_eq!(opts.connect_timeout, Duration::from_secs(15));
    let mut session =
        vpn_core::TunnelSession::connect(Arc::new(failover_engine(&pki, remotes)), opts)
            .await
            .expect("a later attempt reaches the live remote");
    let (tried, completed) = selected(&mut session.take_events().unwrap());
    assert!(completed);
    assert_eq!(tried.last(), Some(&addr));
    // No remote was tried twice: the second attempt started where the first stopped.
    let first = holes[0].local_addr().unwrap();
    assert_eq!(
        tried.iter().filter(|a| **a == first).count(),
        1,
        "{tried:?}"
    );
    session.disconnect().await.unwrap();
    drop(holes);
}

/// A remote's addresses are tried in turn: one that draws ICMP errors gives way to the
/// next within the remote's slice.
#[tokio::test]
async fn an_unusable_first_address_gives_way_to_the_next() {
    let pki = Pki::new();
    let closed = closed_port().await;
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let engine = failover_engine(&pki, vec![addr.to_string()]);
    let (ctx, _cancel, mut events) = ctx(Duration::from_secs(10));
    let until = Instant::now() + Duration::from_secs(9);
    let (control, _socket, used) = engine
        .connect_addresses(Transport::Udp, &[closed, addr], until, None, &ctx)
        .await
        .unwrap();
    assert!(control.is_established());
    assert_eq!(used, addr);
    assert_eq!(selected(&mut events), (vec![closed, addr], false));
}

/// One ICMP error before the server reset, as a blind spoofer could send, keeps the
/// remote: the server comes up before the retransmission and the client connects to it.
#[tokio::test]
async fn one_icmp_error_does_not_move_to_the_next_remote() {
    let pki = Pki::new();
    let late = closed_port().await;
    let (other, other_obs) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, cancel, mut events) = ctx(Duration::from_secs(10));
    let engine = failover_engine(&pki, vec![late.to_string(), other.to_string()]);
    let connect = tokio::spawn(async move { engine.connect(ctx).await });
    // The first reset draws one port unreachable; the retransmission follows 1 s later.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let server = TestServer::new(pki.server_config(&[&TLS13], None));
    let (_, obs) = spawn_test_server_at(server, Behavior::default(), late).await;
    let t = connect.await.unwrap().unwrap();
    assert!(obs.lock().unwrap().client_datagrams >= 1);
    assert_eq!(other_obs.lock().unwrap().client_datagrams, 0);
    assert_eq!(selected(&mut events), (vec![late], true));
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// A server that refused our certificate decides what is reported, wherever it stands in
/// the list.
#[test]
fn a_refused_certificate_is_reported_whatever_the_order() {
    let refused = || VpnError::AuthenticationFailed("certificate".into());
    let silent = || VpnError::Handshake("no answer".into());
    for order in [[refused(), silent()], [silent(), refused()]] {
        let last = order
            .into_iter()
            .fold(None, |last, e| Some(telling(last, e)));
        assert!(matches!(last, Some(VpnError::AuthenticationFailed(_))));
    }
}
