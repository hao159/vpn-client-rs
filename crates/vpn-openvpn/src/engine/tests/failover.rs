//! Remote failover within one connect attempt.

use super::*;

/// A localhost UDP port with nothing bound: sends to it draw ICMP port unreachable.
pub(super) async fn closed_port() -> SocketAddr {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap()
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
    let mut remotes = Vec::new();
    let mut closed = Vec::new();
    for _ in 0..7 {
        let a = closed_port().await;
        closed.push(a);
        remotes.push(a.to_string());
    }
    let (addr, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    remotes.push(addr.to_string());
    let (ctx, cancel, mut events) = ctx(Duration::from_secs(15));
    let started = std::time::Instant::now();
    let t = failover_engine(&pki, remotes).connect(ctx).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(14),
        "{:?}",
        started.elapsed()
    );
    closed.push(addr);
    assert_eq!(selected(&mut events), (closed, true));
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
