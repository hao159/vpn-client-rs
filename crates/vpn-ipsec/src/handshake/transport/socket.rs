//! Bounded first-child transport over a single connected IKE/ESP socket.
//! Private lab path. No plaintext L2TP socket, tunnel fallback, IP forwarding
//! or reauthentication. This is deliberately not registered as a VPN engine.

use super::*;
use vpn_l2tp::{Ids, Phase as CallPhase};

fn failed(f: Failure) -> VpnError {
    match f {
        Failure::Final(e) | Failure::Unauthenticated(e) => e,
    }
}

async fn authenticate(
    ex: &Exchanger,
    client: &mut ReviewTransport,
    mut request: Vec<u8>,
) -> Result<(), VpnError> {
    loop {
        let result = ex
            .round_trip(&request, |msg| match client.receive(msg) {
                Ok(Step::Ignore) => Verdict::Ignore,
                result => Verdict::Done(result),
            })
            .await
            .map_err(|_| VpnError::Handshake("L2TP IKE_AUTH exchange failed".into()))?;
        match result.map_err(failed)? {
            Step::Confirmed => return Ok(()),
            Step::Send(next) => request = next,
            Step::Ignore => unreachable!("ignored response consumed by exchanger"),
        }
    }
}

async fn establish_child(
    ex: &Exchanger,
    config: &IpsecConfig,
    gateway: SocketAddrV4,
    port: NonZeroU16,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<ReviewTransport, VpnError> {
    config.validate()?;
    let SocketAddr::V4(local) = ex.local_addr()? else {
        return Err(VpnError::Unsupported("L2TP requires IPv4"));
    };
    if ex.peer_addr()? != SocketAddr::V4(gateway)
        || config.gateway != gateway.to_string()
        || config.fortigate_compat
        || config.needs_prompter()
        || config.push_wait.is_some()
    {
        return Err(VpnError::Unsupported("invalid L2TP lab profile"));
    }
    let trust = GatewayTrust::from_pem(&config.ca_pem)
        .map_err(|_| VpnError::Config("invalid L2TP trust".into()))?;
    let identity = GatewayId::parse(&config.gateway_id)
        .map_err(|_| VpnError::Config("invalid L2TP gateway identity".into()))?;
    let password = config
        .eap_password
        .as_ref()
        .ok_or_else(|| VpnError::Config("missing L2TP lab password".into()))?
        .secret();
    let rng = SystemRandom::new();
    let mut init = InitExchange::new(gateway.into(), false, &rng)?;
    let reply = loop {
        let request = init.request().to_vec();
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(VpnError::Cancelled),
            res = ex.round_trip(&request, |msg| match init.on_message(msg, &rng) {
                InitEvent::Ignore(_) => Verdict::Ignore,
                other => Verdict::Done(other),
            }) => res.map_err(|_| VpnError::Handshake("L2TP IKE_SA_INIT exchange failed".into()))?,
        };
        match result {
            InitEvent::Reply(r) => break r,
            InitEvent::Failed(e) => return Err(e),
            InitEvent::Resend => continue,
            InitEvent::Ignore(_) => unreachable!("ignored response consumed by exchanger"),
        }
    };
    let auth = AuthSession::new(
        init.complete(reply).map_err(failed)?,
        config,
        trust,
        identity,
        UnixTime::now(),
        &rng,
        &password,
        None,
    )?;
    let local = SocketAddrV4::new(*local.ip(), port.get());
    let (mut client, first) = ReviewTransport::start(auth, local, gateway).map_err(failed)?;
    let auth_result = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(VpnError::Cancelled),
        r = authenticate(ex, &mut client, first) => r,
    };
    if let Err(error) = auth_result {
        if client.auth.gateway_authenticated() {
            delete_after_failure(ex, &mut client.auth).await;
        }
        return Err(error);
    }
    Ok(client)
}

pub(in crate::handshake) async fn close(
    ex: &Exchanger,
    client: ReviewTransport,
) -> Result<(), VpnError> {
    let mut owner = client.into_cleanup().ok_or(VpnError::SessionClosed)?;
    let request = [Payload::Delete(Delete {
        protocol: protocol::IKE,
        spis: vec![],
    })];
    let answer = informational(ex, owner.context(), &request, Instant::now() + DELETE_WAIT)
        .await
        .map_err(|_| VpnError::Handshake("L2TP IKE DELETE not acknowledged".into()))?;
    if !answer.is_empty() {
        return Err(VpnError::Handshake(
            "unexpected L2TP IKE DELETE response".into(),
        ));
    }
    Ok(())
}

fn esp(bytes: &[u8]) -> Result<&[u8], VpnError> {
    if bytes.starts_with(&crate::exchange::NON_ESP_MARKER) {
        return Err(VpnError::TunnelLost(
            "unexpected IKE during bounded L2TP control".into(),
        ));
    }
    Ok(bytes)
}

// The LNS need not support our separate, strict mutual PPP method to prove
// its transport selectors and call-control path. Cancel before starting PPP.
pub(in crate::handshake) async fn control_only(
    ex: &Exchanger,
    client: &mut ReviewTransport,
) -> Result<(), VpnError> {
    let rng = SystemRandom::new();
    let id = || -> Result<NonZeroU16, VpnError> {
        loop {
            if let Some(value) = NonZeroU16::new(u16::from_be_bytes(random(&rng)?)) {
                return Ok(value);
            }
        }
    };
    let ids = Ids {
        tunnel: id()?,
        session: id()?,
    };
    let (mut call, first) =
        client.start_call(ids, u32::from_be_bytes(random(&rng)?), 10_000_000)?;
    ex.send_raw(&first).await?;
    let mut buf = vec![0; 65536];
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut stopping = false;
    loop {
        let reply = tokio::select! {
            biased;
            _ = timer.tick() => call.tick()?,
            n = ex.recv_raw(&mut buf) => {
                call.receive(esp(&buf[..n?])?)?
            }
        };
        match call.phase() {
            CallPhase::WaitCall => call.stop_before_ppp()?,
            CallPhase::Stopping => stopping = true,
            CallPhase::Ppp | CallPhase::Draining => {
                return Err(VpnError::Handshake(
                    "L2TP call refused or unexpected PPP".into(),
                ));
            }
            _ => {}
        }
        if let Some(reply) = reply {
            ex.send_raw(&reply).await?;
        }
        if call.phase() == CallPhase::Closed {
            return stopping.then_some(()).ok_or(VpnError::SessionClosed);
        }
    }
}

#[cfg(any(feature = "l2tp-lab", all(test, target_os = "linux")))]
fn inside_guest() -> bool {
    cfg!(target_os = "linux")
        && std::env::var("VPNRS_L2TP_GUEST").as_deref() == Ok("1")
        && std::fs::read_to_string("/proc/cmdline")
            .is_ok_and(|s| s.split_ascii_whitespace().any(|p| p == "vpnrs.lab=l2tp"))
}

#[cfg(all(test, target_os = "linux"))]
fn require_guest() {
    assert!(inside_guest());
}

#[cfg(all(test, target_os = "linux"))]
async fn connected() -> (Exchanger, ReviewTransport) {
    use std::os::unix::fs::PermissionsExt;
    require_guest();
    let gateway = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 4500);
    let ex = Exchanger::connect(
        gateway.into(),
        vpn_core::ConnectDeadline::new(Duration::from_secs(25), Duration::ZERO),
    )
    .await
    .unwrap();
    assert_eq!(ex.local_addr().unwrap().ip(), Ipv4Addr::new(192, 0, 2, 4));
    let pass = "/run/client/pass";
    assert_eq!(
        std::fs::metadata(pass).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let cfg = IpsecConfig {
        gateway: gateway.to_string(),
        ca_pem: std::fs::read_to_string("/run/client/ca.crt").unwrap(),
        gateway_id: "gateway.lab.test".into(),
        eap_identity: "vpnrs@lab.test".into(),
        eap_password: Some(crate::EapPassword::new(
            std::fs::read_to_string(pass).unwrap(),
        )),
        ..Default::default()
    };
    let client = establish_child(
        &ex,
        &cfg,
        gateway,
        NonZeroU16::new(45020).unwrap(),
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap();
    eprintln!("l2tp: child confirmed");
    (ex, client)
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
#[ignore = "isolated stock strongSwan/xl2tpd guest only"]
async fn stock_checksum_policy() {
    use crate::esp::l2tp::{IDS, take_missing_checksum_sccrp};
    let (ex, mut client) = connected().await;
    let (mut call, first) = client.start_call(IDS, 1, 10_000_000).unwrap();
    assert!(!take_missing_checksum_sccrp());
    ex.send_raw(&first).await.unwrap();
    let mut buf = vec![0; 65536];
    let result = tokio::time::timeout(Duration::from_secs(8), ex.recv_raw(&mut buf)).await;
    let refused = result.is_ok_and(|n| {
        n.is_ok_and(|n| {
            call.receive(&buf[..n]).is_ok_and(|result| result.is_none())
                && call.phase() == CallPhase::WaitTunnel
                && take_missing_checksum_sccrp()
        })
    });
    call.cancel();
    drop(call);
    close(&ex, client).await.unwrap();
    // A timeout, malformed input, failed authentication or missing DELETE
    // acknowledgement can never count as the expected policy refusal.
    assert!(refused);
    eprintln!("l2tp: authenticated SCCRP missing checksum refused and IKE DELETE acknowledged");
}

#[cfg(all(test, target_os = "linux", feature = "l2tp-ipv4"))]
pub(in crate::handshake) mod lab;

#[cfg(feature = "l2tp-ipv4")]
pub(in crate::handshake) mod data;

#[cfg(feature = "l2tp-lab")]
mod engine;
#[cfg(feature = "l2tp-lab")]
pub use engine::{L2tpLabControl, L2tpLabEngine};
