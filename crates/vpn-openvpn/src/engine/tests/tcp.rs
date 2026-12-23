//! The TCP transport: the same test servers behind a front that speaks openvpn's framing.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::*;

/// How the front treats the stream towards the client.
#[derive(Clone, Copy)]
enum Writes {
    /// Every byte in a segment of its own.
    Bytewise,
    /// Packets collected for a moment, then written at once.
    Collected,
    /// Junk data packets of one byte without a pause around the real ones, from the
    /// client's first data packet on.
    Flooded,
}

/// Many frames, each a data packet that is too short to be one.
fn junk() -> Vec<u8> {
    [0, 1, crate::wire::DATA_V2 << 3].repeat(20_000)
}

/// Accepts connections on `bind` and relays each to the UDP server at `server`. Sending
/// on the returned channel closes the open connections.
async fn front(server: SocketAddr, bind: &str, writes: Writes) -> (SocketAddr, watch::Sender<u32>) {
    let listener = TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (cut, cuts) = watch::channel(0);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut cuts = cuts.clone();
            cuts.mark_unchanged();
            tokio::spawn(async move {
                tokio::select! {
                    _ = relay(stream, server, writes) => {}
                    _ = cuts.changed() => {}
                }
            });
        }
    });
    (addr, cut)
}

async fn relay(stream: TcpStream, server: SocketAddr, writes: Writes) {
    stream.set_nodelay(true).unwrap();
    let (mut from_client, mut to_client) = stream.into_split();
    let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    udp.connect(server).await.unwrap();
    let up = udp.clone();
    let has_data = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_data = has_data.clone();
    let upstream = async move {
        while let Ok(len) = from_client.read_u16().await {
            let mut p = vec![0; usize::from(len)];
            from_client.read_exact(&mut p).await.unwrap();
            if crate::wire::opcode(&p).is_some_and(crate::wire::is_data) {
                seen_data.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            up.send(&p).await.unwrap();
        }
    };
    let downstream = async move {
        let mut buf = vec![0; 70_000];
        let junk = junk();
        loop {
            let mut out = Vec::new();
            let flooding = has_data.load(std::sync::atomic::Ordering::Relaxed);
            let n = if matches!(writes, Writes::Flooded) && flooding {
                loop {
                    match udp.try_recv(&mut buf) {
                        Ok(n) => break n,
                        Err(_) if to_client.write_all(&junk).await.is_err() => return,
                        Err(_) => {}
                    }
                }
            } else {
                udp.recv(&mut buf).await.unwrap()
            };
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(&buf[..n]);
            let sent = match writes {
                Writes::Bytewise => {
                    let mut sent = Ok(());
                    for b in &out {
                        sent = to_client.write_all(&[*b]).await;
                    }
                    sent
                }
                Writes::Flooded => to_client.write_all(&out).await,
                Writes::Collected => {
                    let until = Instant::now() + Duration::from_millis(5);
                    while let Ok(n) = tokio::time::timeout_at(until, udp.recv(&mut buf)).await {
                        let n = n.unwrap();
                        out.extend_from_slice(&(n as u16).to_be_bytes());
                        out.extend_from_slice(&buf[..n]);
                    }
                    to_client.write_all(&out).await
                }
            };
            if sent.is_err() {
                return;
            }
        }
    };
    tokio::select! { _ = upstream => {}, _ = downstream => {} }
}

fn tcp_config(pki: &Pki, addr: SocketAddr) -> OpenVpnConfig {
    config(pki, vec![format!("tcp://{addr}")])
}

/// Sends `count` packets of `len` bytes and expects each one back, in order.
async fn assert_echoes(t: &mut EstablishedTunnel, count: usize, len: usize) {
    for i in 0..count {
        let mut p = ip(ME, SERVER, len);
        p[20] = i as u8;
        t.packets.tx.send(p.into()).await.unwrap();
        let back = tokio::time::timeout(Duration::from_secs(5), t.packets.rx.recv())
            .await
            .expect("echo in time")
            .expect("tunnel up");
        assert_eq!((back.len(), back[20]), (len, i as u8));
    }
}

#[tokio::test]
async fn tunnels_over_tcp_carry_traffic_however_the_stream_is_cut() {
    let pki = Pki::new();
    for (bind, writes) in [
        ("127.0.0.1:0", Writes::Bytewise),
        ("127.0.0.1:0", Writes::Collected),
        ("[::1]:0", Writes::Collected),
    ] {
        let (server, obs) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
        let (addr, _cut) = front(server, bind, writes).await;
        let (ctx, cancel, mut events) = ctx(Duration::from_secs(10));
        let engine = OpenVpnEngine::new(tcp_config(&pki, addr)).unwrap();
        let mut t = engine.connect(ctx).await.unwrap();
        assert_eq!(
            events.recv().await,
            Some(SessionEvent::RemoteSelected { remote: addr })
        );
        assert_echoes(&mut t, 20, 1500).await;
        cancel.cancel();
        t.driver.await.unwrap().unwrap();
        // The end of the stream says it all.
        assert_eq!(obs.lock().unwrap().exit_notifications, 0);
    }
}

#[tokio::test]
async fn a_renegotiation_over_tcp_moves_traffic_to_the_new_key() {
    let pki = Pki::new();
    let behavior = Behavior {
        renegotiate: true,
        ..Behavior::default()
    };
    let (server, obs) = spawn_server(&pki, PUSH_REPLY.into(), behavior).await;
    let (addr, _cut) = front(server, "127.0.0.1:0", Writes::Collected).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let engine = OpenVpnEngine::new(tcp_config(&pki, addr)).unwrap();
    let mut t = engine.connect(ctx).await.unwrap();
    let started = Instant::now();
    while obs.lock().unwrap().data_key_ids.last() != Some(&1) {
        assert!(started.elapsed() < Duration::from_secs(10), "no new key");
        assert_echoes(&mut t, 1, 100).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// Many packets in flight both ways at once, more than any buffer on the way holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_over_tcp_neither_blocks_nor_reorders() {
    let pki = Pki::new();
    let (server, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (addr, _cut) = front(server, "127.0.0.1:0", Writes::Collected).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let engine = OpenVpnEngine::new(tcp_config(&pki, addr)).unwrap();
    let mut t = engine.connect(ctx).await.unwrap();
    let tx = t.packets.tx.clone();
    let count = 5000u32;
    let sender = tokio::spawn(async move {
        for i in 0..count {
            let mut p = ip(ME, SERVER, 1400);
            p[20..24].copy_from_slice(&i.to_be_bytes());
            tx.send(p.into()).await.unwrap();
        }
    });
    // The UDP leg behind the front may drop packets; the stream may not reorder them.
    let (mut last, mut received) = (None, 0);
    while let Ok(Some(p)) =
        tokio::time::timeout(Duration::from_millis(500), t.packets.rx.recv()).await
    {
        let i = u32::from_be_bytes(p[20..24].try_into().unwrap());
        assert!(last < Some(i), "{last:?} then {i}");
        last = Some(i);
        received += 1;
    }
    sender.await.unwrap();
    assert!(received > 100, "{received} of {count}");
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_closed_connection_is_a_lost_tunnel_and_the_session_rebinds() {
    let pki = Pki::new();
    let (server, _, accepted) = spawn_reconnecting_server(&pki, vec![PUSH_REPLY.into()]).await;
    let (addr, cut) = front(server, "127.0.0.1:0", Writes::Collected).await;
    let engine = OpenVpnEngine::new(tcp_config(&pki, addr)).unwrap();
    let (session, mut generations) = manage(engine).await;
    let mut packets = generations.recv().await.unwrap();
    echo(&mut packets, ME).await;
    cut.send_modify(|n| *n += 1);
    let mut packets = tokio::time::timeout(Duration::from_secs(10), generations.recv())
        .await
        .expect("a second generation")
        .unwrap();
    echo(&mut packets, ME).await;
    assert_eq!(*accepted.lock().unwrap(), 2);
    session.disconnect().await.unwrap();
}

/// What `connect` returns for a server that runs `serve` on each connection.
async fn connect_to<F>(serve: fn(TcpStream) -> F) -> (VpnError, Duration)
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    let (ctx, _cancel, _events) = ctx(Duration::from_millis(2500));
    let engine = OpenVpnEngine::new(tcp_config(&Pki::new(), addr)).unwrap();
    let started = Instant::now();
    let e = engine.connect(ctx).await.err().expect("must fail");
    (e, started.elapsed())
}

#[tokio::test]
async fn a_server_that_closes_garbles_or_stays_silent_fails_the_attempt() {
    let retryable =
        |e: &VpnError, text: &str| matches!(e, VpnError::Handshake(m) if m.contains(text));
    let (e, after) = connect_to(|_| async {}).await;
    assert!(retryable(&e, "TCP connection"), "{e:?}");
    assert!(after < Duration::from_secs(1));

    let (e, _) = connect_to(|mut s| async move {
        s.write_all(b"\0\0HTTP/1.1 400 Bad Request").await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;
    assert!(retryable(&e, "bad packet length 0"), "{e:?}");

    // A length without the packet: it waits, but no longer than the attempt.
    let (e, after) = connect_to(|mut s| async move {
        s.write_all(&[0xff, 0xff, 1, 2, 3]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;
    assert!(matches!(e, VpnError::Timeout { .. }), "{e:?}");
    assert!(after < Duration::from_millis(2500));
}

#[tokio::test]
async fn a_refused_tcp_remote_gives_way_to_the_next_and_transports_mix() {
    let pki = Pki::new();
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let (server, _) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let remotes = vec![format!("tcp://{closed}"), format!("udp://{server}")];
    let started = Instant::now();
    let engine = OpenVpnEngine::new(config(&pki, remotes)).unwrap();
    let mut t = engine.connect(ctx).await.unwrap();
    // Before the first remote's half of the ten seconds ends. Windows takes two seconds to
    // report a refused connection.
    assert!(started.elapsed() < Duration::from_millis(4500));
    assert_echoes(&mut t, 1, 60).await;
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

#[tokio::test]
async fn cancelling_during_a_tcp_handshake_ends_it_and_closes_the_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (ctx, cancel, _events) = ctx(Duration::from_secs(10));
    let engine = OpenVpnEngine::new(tcp_config(&Pki::new(), addr)).unwrap();
    let connect = tokio::spawn(async move { engine.connect(ctx).await.err() });
    let (mut peer, _) = listener.accept().await.unwrap();
    peer.read_u16().await.unwrap();
    cancel.cancel();
    assert!(matches!(connect.await.unwrap(), Some(VpnError::Cancelled)));
    let mut rest = Vec::new();
    // Ends with the stream, in order or with a reset.
    let _ = tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut rest))
        .await
        .expect("the stream was closed");
}

/// Writes frames of one byte without a pause until the client hangs up.
async fn flood(stream: TcpStream) {
    let frames = junk();
    let (_rd, mut wr) = stream.into_split();
    while wr.write_all(&frames).await.is_ok() {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_established_tunnel_still_sends_while_the_server_floods() {
    let pki = Pki::new();
    let (server, obs) = spawn_server(&pki, PUSH_REPLY.into(), Behavior::default()).await;
    let (addr, _cut) = front(server, "127.0.0.1:0", Writes::Flooded).await;
    let (ctx, cancel, _events) = ctx(Duration::from_secs(20));
    let engine = OpenVpnEngine::new(tcp_config(&pki, addr)).unwrap();
    let t = engine.connect(ctx).await.unwrap();
    // Looks at the server's side: an answer waits behind the junk the kernel has buffered.
    for i in 0..20 {
        let started = Instant::now();
        t.packets
            .tx
            .send(ip(ME, SERVER, 1000).into())
            .await
            .unwrap();
        while obs.lock().unwrap().data_packets.len() <= i {
            assert!(started.elapsed() < Duration::from_secs(2), "packet {i}");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    cancel.cancel();
    t.driver.await.unwrap().unwrap();
}

/// The flood runs on a thread and runtime of its own, so only the client can be starved.
fn flooding_server() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = TcpListener::from_std(listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            // Bounded, so that a starved client fails the test instead of hanging it.
            let _ = tokio::time::timeout(Duration::from_secs(8), flood(stream)).await;
        });
    });
    addr
}

#[tokio::test]
async fn a_server_that_floods_the_handshake_starves_neither_the_deadline_nor_other_tasks() {
    let pki = Pki::new();
    let config = tcp_config(&pki, flooding_server());
    let started = std::time::Instant::now();
    let timer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        started.elapsed()
    });
    // One attempt: the server is gone afterwards, and Windows takes seconds to say so.
    let opts = vpn_core::SessionOptions {
        connect_timeout: Duration::from_secs(2),
        reconnect: vpn_core::ReconnectPolicy {
            max_attempts: 1,
            ..Default::default()
        },
        ..vpn_core::SessionOptions::default()
    };
    let engine = Arc::new(OpenVpnEngine::new(config).unwrap());
    let r = vpn_core::TunnelSession::connect(engine, opts).await;
    assert!(matches!(r, Err(VpnError::Timeout { .. })), "{:?}", r.err());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let slept = timer.await.unwrap();
    assert!(slept < Duration::from_millis(1500), "{slept:?}");
}
