//! Drive one fixed endpoint pair over an authenticated transport. This
//! bounded adapter never installs routes on the host or owns a clear socket.
//! On timeout, unexpected IKE or transport failure, its caller must drop
//! the borrowed link and close the parent, never restart an inner session.
use super::control::ppp::ipv4::{PointToPoint, Received};
use super::*;
use tokio::sync::mpsc::error::TrySendError;
use vpn_core::EnginePackets;
use vpn_l2tp::EapTls;

pub(super) async fn setup<'a>(
    ex: &Exchanger,
    client: &'a mut ReviewTransport,
    ids: Ids,
    auth: EapTls,
    local: Ipv4Addr,
    remote: Ipv4Addr,
) -> Result<PointToPoint<'a>, VpnError> {
    let (mut control, first) = client.start_call(ids, 1, 10_000_000)?;
    ex.send_raw(&first).await?;
    let mut buf = vec![0; 65536];
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while control.phase() != CallPhase::Ppp {
        let response = tokio::select! {
            _ = timer.tick() => control.tick()?,
            n = ex.recv_raw(&mut buf) => control.receive(esp(&buf[..n?])?)?,
        };
        if let Some(bytes) = response {
            ex.send_raw(&bytes).await?;
        }
    }
    let (mut setup, first) = control.into_ppp(auth)?;
    ex.send_raw(&first).await?;
    setup.sent()?;
    while !setup.complete() {
        let response = tokio::select! {
            _ = timer.tick() => setup.tick()?,
            n = ex.recv_raw(&mut buf) => setup.receive(esp(&buf[..n?])?)?,
        };
        if let Some(bytes) = response {
            ex.send_raw(&bytes).await?;
            setup.sent()?;
        }
    }
    setup.into_ipv4(local, remote)
}

// Never let a slow stack block liveness or protected teardown. A full
// bounded queue means packet loss, not loss of the security association.
fn deliver(chan: &EnginePackets, ip: &[u8]) -> Result<(), VpnError> {
    match chan.to_netstack.try_reserve() {
        Ok(permit) => permit.send(ip.to_vec().into()),
        Err(TrySendError::Full(_)) => {}
        Err(TrySendError::Closed(_)) => return Err(VpnError::SessionClosed),
    }
    Ok(())
}

#[test]
fn full_inbound_queue_drops_one_packet_but_closed_stack_ends_the_call() {
    let (mut net, chan) = vpn_core::packet_channel(1);
    deliver(&chan, &[1]).unwrap();
    deliver(&chan, &[2]).unwrap();
    assert_eq!(net.rx.try_recv().unwrap().as_ref(), &[1]);
    deliver(&chan, &[3]).unwrap();
    assert_eq!(net.rx.try_recv().unwrap().as_ref(), &[3]);
    drop(net);
    assert!(matches!(deliver(&chan, &[4]), Err(VpnError::SessionClosed)));
}

pub(super) async fn relay(
    ex: &Exchanger,
    link: &mut PointToPoint<'_>,
    chan: &mut EnginePackets,
) -> Result<(), VpnError> {
    let mut buf = vec![0; 65536];
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = timer.tick() => if let Some(bytes) = link.tick()? {
                ex.send_raw(&bytes).await?;
            },
            n = ex.recv_raw(&mut buf) => match link.receive(esp(&buf[..n?])?)? {
                Received::Packet(ip) => deliver(chan, &ip)?,
                Received::Reply(bytes) => ex.send_raw(&bytes).await?,
                Received::Dropped => {},
            },
            ip = chan.from_netstack.recv() => {
                let ip = ip.ok_or(VpnError::SessionClosed)?;
                if let Some(bytes) = link.send(&ip)? {
                    ex.send_raw(&bytes).await?;
                }
            },
        }
    }
}

pub(super) async fn stop(ex: &Exchanger, mut link: PointToPoint<'_>) -> Result<(), VpnError> {
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    ex.send_raw(&link.stop()?).await?;
    let mut buf = vec![0; 65536];
    while !link.closed() {
        tokio::select! {
            _ = timer.tick() => if let Some(bytes) = link.tick()? {
                ex.send_raw(&bytes).await?;
            },
            n = ex.recv_raw(&mut buf) => if let Received::Reply(bytes) = link.receive(esp(&buf[..n?])?)? {
                ex.send_raw(&bytes).await?;
            },
        }
    }
    Ok(())
}

// Pause the data-plane owner during this single PFS renewal. No clear socket,
// reauthentication or overlapping sequence spaces. Unmarked ESP datagrams
// are not an IKE answer and cannot implicitly complete the handover.
#[cfg(feature = "l2tp-rekey")]
pub(in crate::handshake) async fn renew<'a>(
    ex: &Exchanger,
    link: PointToPoint<'a>,
) -> Result<PointToPoint<'a>, VpnError> {
    let (mut rotation, request) = link.renew()?;
    ex.send(&request).await?;
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut buf = vec![0; 65536];
    while !rotation.complete() {
        let message = tokio::select! {
            biased;
            _ = timer.tick() => rotation.tick()?,
            n = ex.recv_raw(&mut buf) => {
                let Some(ike) = buf[..n?].strip_prefix(&crate::exchange::NON_ESP_MARKER) else {
                    continue;
                };
                rotation.receive(ike)?
            }
        };
        if let Some(bytes) = message {
            ex.send(&bytes).await?;
        }
    }
    rotation.resume()
}
