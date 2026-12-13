//! Drive one fixed endpoint pair over an authenticated transport. This
//! bounded adapter never installs routes on the host or owns a clear socket.
//! On timeout, unexpected IKE or transport failure, its caller must drop
//! the borrowed link and close the parent, never restart an inner session.
use super::control::ppp::ipv4::{PointToPoint, Received};
use super::*;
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

pub(super) async fn relay(
    ex: &Exchanger,
    link: &mut PointToPoint<'_>,
    mut chan: EnginePackets,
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
                Received::Packet(ip) => chan.to_netstack.try_send(ip.to_vec().into())
                    .map_err(|_| VpnError::TunnelLost("L2TP stack unavailable".into()))?,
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
