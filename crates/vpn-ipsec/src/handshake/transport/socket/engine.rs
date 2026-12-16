//! Single-use guest engine. Never accepts caller-selected routes, DNS or peers.
//! Keep the parent, its unique transport borrow and the UDP socket in one task.
use super::*;
use std::sync::Mutex;
use tokio::sync::oneshot;
use vpn_core::{
    Capabilities, EngineContext, EstablishedTunnel, NetstackPackets, OperatingMode, ProtocolKind,
    TunnelConfig, VpnEngine, packet_channel,
};
use vpn_l2tp::EapTls;

const GATEWAY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 4500);
const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const IDS: Ids = Ids {
    tunnel: NonZeroU16::new(0x1234).unwrap(),
    session: NonZeroU16::new(0x0056).unwrap(),
};
type Ready = oneshot::Sender<Result<(TunnelConfig, NetstackPackets), VpnError>>;
type Receipt = oneshot::Sender<Result<(), VpnError>>;

/// Experimental transport-mode engine, only for the offline L2TP guest.
pub struct L2tpLabEngine(Mutex<Option<(IpsecConfig, EapTls, Receipt)>>);

impl L2tpLabEngine {
    /// Single attempt with disposable IKE and PPP identities. The receipt is
    /// separate because a normal session disconnect does not report remote ACKs.
    pub fn new(
        config: IpsecConfig,
        auth: EapTls,
    ) -> (Self, oneshot::Receiver<Result<(), VpnError>>) {
        let (tx, rx) = oneshot::channel();
        (Self(Mutex::new(Some((config, auth, tx)))), rx)
    }
}

#[async_trait::async_trait]
impl VpnEngine for L2tpLabEngine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            protocol: ProtocolKind::Ipsec,
            modes: vec![OperatingMode::Userspace],
            ipv4: true,
            ipv6: false,
            interactive_auth: false,
        }
    }

    async fn connect(&self, ctx: EngineContext) -> Result<EstablishedTunnel, VpnError> {
        if !inside_guest() {
            return Err(VpnError::Unsupported("isolated L2TP guest required"));
        }
        let (config, auth, receipt) = self
            .0
            .lock()
            .map_err(|_| VpnError::SessionClosed)?
            .take()
            .ok_or(VpnError::SessionClosed)?;
        if config.gateway != GATEWAY.to_string()
            || config.gateway_id != "gateway.lab.test"
            || auth.server.name != "auth.test"
        {
            return Err(VpnError::Unsupported("unexpected L2TP guest peer"));
        }
        let guard = ctx.cancel.clone().drop_guard();
        let (tx, rx) = oneshot::channel();
        let driver = tokio::spawn(async move {
            let mut ready = Some(tx);
            let result = drive(ctx, config, auth, &mut ready, receipt).await;
            if let Some(tx) = ready {
                let _ = tx.send(Err(result.err().unwrap_or(VpnError::SessionClosed)));
                return Ok(());
            }
            result
        });
        let (config, packets) = rx.await.map_err(|_| VpnError::SessionClosed)??;
        guard.disarm();
        Ok(EstablishedTunnel {
            config,
            packets,
            driver,
        })
    }
}

async fn drive(
    ctx: EngineContext,
    config: IpsecConfig,
    auth: EapTls,
    ready: &mut Option<Ready>,
    receipt: Receipt,
) -> Result<(), VpnError> {
    let ex = Exchanger::connect(
        GATEWAY.into(),
        ctx.deadline.with_margin(crate::engine::CONNECT_MARGIN),
    )
    .await?;
    if ex.local_addr()?.ip() != Ipv4Addr::new(192, 0, 2, 4) {
        return Err(VpnError::Unsupported("unexpected L2TP guest source"));
    }
    let mut client = establish_child(
        &ex,
        &config,
        GATEWAY,
        NonZeroU16::new(45020).unwrap(),
        &ctx.cancel,
    )
    .await?;
    drop(config);
    // Every path after CHILD confirmation, including failed PPP or a dropped
    // connect future, goes through protected parent deletion below.
    let result = async {
        let mut link = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(VpnError::Cancelled),
            _ = tokio::time::sleep_until(ex.deadline()) => return Err(VpnError::Handshake("L2TP setup deadline".into())),
            r = data::setup(&ex, &mut client, IDS, auth, LOCAL, REMOTE) => r?,
        };
        // setup already verified both IPCP endpoints. DNS is pinned lab
        // policy, not advertised by IPCP. No system resolver or host routes.
        let config = TunnelConfig {
            addresses: vec![IpAddr::V4(LOCAL).into()],
            mtu: link.mtu() as u16,
            routes: vec![IpAddr::V4(REMOTE).into()],
            dns: vec![IpAddr::V4(REMOTE)],
        };
        config.validate()?;
        let (packets, channel) = packet_channel(ctx.packet_capacity);
        let published = ready.take().expect("single publication").send(Ok((config, packets))).is_ok();
        let traffic = if published {
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => Ok(()),
                r = data::relay(&ex, &mut link, channel) => r,
            }
        } else {
            Err(VpnError::Cancelled)
        };
        let stop = tokio::time::timeout(Duration::from_secs(2), data::stop(&ex, link)).await
            .map_err(|_| VpnError::Handshake("L2TP StopCCN deadline".into()))?;
        stop?;
        // The facade retires its userspace stack before signalling raw disconnect.
        match traffic {
            Err(VpnError::SessionClosed) => Ok(()),
            other => other,
        }
    }.await;
    let delete = close(&ex, client).await;
    let result = result.and(delete);
    if ready.is_some() {
        return result;
    }
    let failed = result.is_err();
    let _ = receipt.send(result);
    if failed {
        Err(VpnError::TunnelLost("L2TP guest driver stopped".into()))
    } else {
        Ok(())
    }
}
