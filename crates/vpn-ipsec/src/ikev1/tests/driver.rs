//! The running tunnel: traffic, rekeys, liveness and deletion.

use super::*;

struct Running {
    log: Arc<Mutex<Log>>,
    orders: mpsc::UnboundedSender<Order>,
    packets: NetstackPackets,
    cancel: CancellationToken,
    client: JoinHandle<vpn_core::Result<()>>,
    gateway: JoinHandle<()>,
    // Held open: the driver reports drops here.
    _events: mpsc::Receiver<vpn_core::SessionEvent>,
}

async fn start(behaviour: Behaviour) -> Running {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (log, orders, gateway) = serve(socket, behaviour);
    let deadline = ConnectDeadline::new(Duration::from_secs(20), Duration::ZERO);
    let exchanger = Exchanger::connect(addr, deadline).await.unwrap();
    let up = establish(
        &config(addr),
        &exchanger,
        LOCAL_PORT,
        Lifetimes::default(),
        &reporter(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let (packets, engine) = packet_channel(64);
    let (events, event_rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let client = tokio::spawn(super::super::driver::run(
        up,
        super::super::driver::Params {
            exchanger,
            packets: engine,
            mtu: 1438,
            dpd_interval: Duration::from_secs(30),
            events,
            cancel: cancel.clone(),
        },
    ));
    // The gateway has read the last quick mode message and holds the SA pair too.
    while log.lock().unwrap().confirmed == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Running {
        log,
        orders,
        packets,
        cancel,
        client,
        gateway,
        _events: event_rx,
    }
}

impl Running {
    fn log(&self) -> Log {
        self.log.lock().unwrap().clone()
    }

    fn order(&self, order: Order) {
        assert!(self.orders.send(order).is_ok());
    }

    /// One payload each way.
    async fn echo(&mut self, text: &'static [u8]) {
        let sent = self.packets.tx.send(Bytes::from_static(text));
        sent.await.unwrap();
        self.settle().await;
        assert_eq!(self.log().payloads.last().unwrap(), text);
        self.order(Order::Data(text.to_vec()));
        let got = timeout(Duration::from_secs(5), self.packets.rx.recv()).await;
        assert_eq!(got.expect("in time").unwrap(), text);
    }

    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    /// Stops the client and returns what the gateway saw.
    async fn stop(self) -> Log {
        self.cancel.cancel();
        self.client.await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        self.gateway.abort();
        self.log.lock().unwrap().clone()
    }

    async fn lost(self) -> String {
        let ended = timeout(Duration::from_secs(120), self.client).await;
        self.gateway.abort();
        match ended.expect("ended in time").unwrap() {
            Err(VpnError::TunnelLost(why)) => why,
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn payloads_cross_both_ways_and_disconnect_deletes_both_sas() {
    let mut t = start(Behaviour::default()).await;
    t.echo(b"first").await;
    let log = t.stop().await;
    assert_eq!(
        log.deleted,
        [PROTO_ESP, 1],
        "the ESP SA, then the ISAKMP SA"
    );
}

#[tokio::test(start_paused = true)]
async fn an_oversized_payload_is_dropped_and_the_tunnel_stays() {
    let mut t = start(Behaviour::default()).await;
    let big = Bytes::from(vec![0; 1438 - 28 + 1]);
    t.packets.tx.send(big).await.unwrap();
    t.echo(b"still up").await;
    assert_eq!(t.stop().await.payloads.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn both_sas_are_replaced_before_they_expire() {
    let mut t = start(Behaviour::default()).await;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        t.echo(b"an hour later").await;
    }
    let log = t.stop().await;
    assert!(log.main_modes >= 4, "{log:?}");
    assert!(log.quick_modes >= 4, "{log:?}");
    assert_eq!(log.confirmed, log.quick_modes);
}

#[tokio::test(start_paused = true)]
async fn a_shorter_gateway_lifetime_is_honoured() {
    let mut t = start(Behaviour {
        phase1_lifetime: Some(300),
        ..Behaviour::default()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(280)).await;
    t.echo(b"new ISAKMP SA").await;
    assert_eq!(t.stop().await.main_modes, 2);
}

#[tokio::test(start_paused = true)]
async fn the_gateway_may_rekey_the_child_sa() {
    let mut t = start(Behaviour::default()).await;
    t.echo(b"before").await;
    t.order(Order::Rekey);
    t.settle().await;
    t.echo(b"after").await;
    // The gateway drops the pair it replaced.
    t.order(Order::Inform(|sa, _| sa.delete(Some([9; 4]))));
    t.echo(b"later").await;
    assert_eq!(t.stop().await.deleted, [PROTO_ESP, PROTO_ESP, 1]);
}

#[tokio::test(start_paused = true)]
async fn a_silent_gateway_is_probed_and_answers() {
    let mut t = start(Behaviour::default()).await;
    tokio::time::sleep(Duration::from_secs(100)).await;
    let probes = t.log().probes;
    assert!((2..=4).contains(&probes), "{probes}");
    t.echo(b"alive").await;
    t.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_dead_gateway_ends_the_tunnel() {
    let t = start(Behaviour::default()).await;
    t.order(Order::Silence);
    let why = t.lost().await;
    assert!(why.contains("liveness check"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_stops_answering_a_rekey_ends_the_tunnel() {
    let t = start(Behaviour {
        dpd: false,
        ..Behaviour::default()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3000)).await;
    assert_eq!(t.log().probes, 0, "it announced no dead peer detection");
    t.order(Order::Silence);
    let ended = timeout(Duration::from_secs(700), t.client).await.unwrap();
    assert!(
        matches!(ended.unwrap(), Err(VpnError::TunnelLost(why)) if why.contains("did not answer"))
    );
    t.gateway.abort();
}

/// Main mode is not authenticated until it ends, so a broken one says nothing about the
/// SAs in use: they carry on, and the client tries again while they last.
#[tokio::test(start_paused = true)]
async fn a_failed_isakmp_sa_replacement_keeps_the_tunnel_and_is_retried() {
    for how in [BrokenMainMode::BadShare, BrokenMainMode::Unanswered] {
        let mut t = start(Behaviour::default()).await;
        t.order(Order::BreakMainMode(how));
        // Renewal starts at 85 to 90 % of the hour.
        tokio::time::sleep(Duration::from_secs(3350)).await;
        assert!(t.log().main_modes >= 2, "a replacement was tried");
        t.echo(b"the current SAs still work").await;
        tokio::time::sleep(Duration::from_secs(200)).await;
        let why = t.lost().await;
        assert!(why.contains("expired without a successful"), "{why}");
    }
}

/// The hash of an old message stays valid as long as the ISAKMP SA, so only its message id
/// tells a replay from a new exchange.
#[tokio::test(start_paused = true)]
async fn replayed_gateway_messages_change_nothing() {
    let mut t = start(Behaviour::default()).await;
    t.order(Order::Rekey);
    t.settle().await;
    t.order(Order::Inform(|sa, _| {
        sa.notify(notify::R_U_THERE, &5u32.to_be_bytes())
    }));
    t.settle().await;
    assert_eq!(t.log().acks, [5]);
    // The probe draws no second answer. The quick mode draws none either: the gateway's
    // side would fail on an answer to an exchange it has finished.
    t.order(Order::Replay(1));
    t.order(Order::Replay(0));
    t.settle().await;
    t.echo(b"after the replays").await;
    let log = t.stop().await;
    assert_eq!(log.acks, [5]);
    assert_eq!(log.quick_modes, 1, "only the client's first");
}

/// IKEv1 protects both directions with the same keys, so the client's own messages verify
/// when they come back. They are not a sign of life.
#[tokio::test(start_paused = true)]
async fn a_dead_gateway_ends_the_tunnel_though_our_messages_come_back() {
    let t = start(Behaviour::default()).await;
    t.order(Order::Reflect);
    t.order(Order::Silence);
    let why = t.lost().await;
    assert!(why.contains("liveness check"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn our_messages_sent_back_do_not_stop_the_rekeys() {
    let mut t = start(Behaviour::default()).await;
    t.order(Order::Reflect);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        t.echo(b"an hour later").await;
    }
    let log = t.stop().await;
    assert!(log.quick_modes >= 4, "{log:?}");
    assert_eq!((log.refusals, log.acks.len()), (0, 0), "{log:?}");
}

/// A gateway that confirmed uses the new SA pair at once and does not know the
/// confirmation was lost; our repeated answer tells it.
#[tokio::test(start_paused = true)]
async fn a_lost_confirmation_of_the_gateways_rekey_is_asked_for_again() {
    let mut t = start(Behaviour::default()).await;
    t.order(Order::LoseAnswer);
    t.order(Order::Rekey);
    tokio::time::sleep(Duration::from_secs(10)).await;
    t.echo(b"on the new pair").await;
    t.stop().await;
}

/// The gateway cannot use a SA pair before our last message, and may wait long before it
/// repeats its answer.
#[tokio::test(start_paused = true)]
async fn a_lost_confirmation_of_our_quick_mode_is_repeated() {
    let mut t = start(Behaviour {
        lose_confirmations: true,
        ..Behaviour::default()
    })
    .await;
    t.echo(b"the first pair").await;
    tokio::time::sleep(Duration::from_secs(3600)).await;
    t.echo(b"a later pair").await;
    let log = t.stop().await;
    assert!(log.quick_modes >= 2, "{log:?}");
    assert_eq!(log.confirmed, log.quick_modes);
}

#[tokio::test(start_paused = true)]
async fn our_confirmation_is_repeated_only_until_the_pair_is_used() {
    let mut t = start(Behaviour::default()).await;
    t.echo(b"used at once").await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(t.stop().await.repeats, 0);

    // Nothing arrives on the pair: the repeats end, and the tunnel does not.
    let mut t = start(Behaviour::default()).await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(t.log().repeats, 4);
    t.echo(b"still up").await;
    assert_eq!(t.stop().await.repeats, 4);
}

#[tokio::test(start_paused = true)]
async fn a_repeated_quick_mode_is_refused_again() {
    let mut t = start(Behaviour::default()).await;
    t.order(Order::RekeyOtherFlow);
    t.settle().await;
    t.echo(b"the current pair stays").await;
    assert_eq!(t.stop().await.refusals, 2);
}

/// Address translation detection is not covered by the proofs of main mode.
#[tokio::test(start_paused = true)]
async fn forged_address_detection_in_a_replacement_changes_nothing() {
    let mut t = start(Behaviour::default()).await;
    t.order(Order::ForgeNat);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        t.echo(b"an hour later").await;
    }
    let log = t.stop().await;
    assert!(log.main_modes >= 4, "{log:?}");
    assert_eq!(log.confirmed, log.quick_modes);
}

#[tokio::test(start_paused = true)]
async fn the_gateways_probe_is_acknowledged_with_its_sequence() {
    let t = start(Behaviour::default()).await;
    t.order(Order::Inform(|sa, _| {
        sa.notify(notify::R_U_THERE, &77u32.to_be_bytes())
    }));
    t.settle().await;
    assert_eq!(t.stop().await.acks, [77]);
}

#[tokio::test(start_paused = true)]
async fn deleting_the_only_child_sa_ends_the_tunnel() {
    let t = start(Behaviour::default()).await;
    t.order(Order::Inform(|sa, spi| sa.delete(Some(spi))));
    let why = t.lost().await;
    assert!(why.contains("deleted the child SA"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn deleting_the_isakmp_sa_starts_a_new_main_mode_and_keeps_the_traffic() {
    let mut t = start(Behaviour::default()).await;
    t.order(Order::Inform(|sa, _| sa.delete(None)));
    t.settle().await;
    t.echo(b"the ESP SA outlives it").await;
    assert_eq!(t.stop().await.main_modes, 2);
}

#[tokio::test(start_paused = true)]
async fn deleting_a_replaced_isakmp_sa_changes_nothing() {
    let mut t = start(Behaviour {
        phase1_lifetime: Some(300),
        ..Behaviour::default()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(280)).await;
    assert_eq!(t.log().main_modes, 2);
    t.order(Order::DeletePrevious);
    t.settle().await;
    t.echo(b"the new one stays").await;
    assert_eq!(t.stop().await.main_modes, 2);
}

#[tokio::test(start_paused = true)]
async fn forged_messages_change_nothing() {
    let mut t = start(Behaviour::default()).await;
    // Deletes of both SAs, encrypted but without a hash that covers them.
    t.order(Order::Forge);
    t.settle().await;
    t.echo(b"unmoved").await;
    t.stop().await;
}

/// The clock cannot hold the time it names.
#[tokio::test(start_paused = true)]
async fn the_longest_lifetime_a_gateway_can_name_changes_nothing() {
    let mut t = start(Behaviour::default()).await;
    t.order(Order::Inform(|sa, _| {
        let mut life = vec![0x80, 11, 0, 1, 0, 12, 0, 8];
        life.extend_from_slice(&u64::MAX.to_be_bytes());
        sa.notify(notify::RESPONDER_LIFETIME, &life)
    }));
    t.settle().await;
    t.echo(b"still up").await;
    t.stop().await;
}
