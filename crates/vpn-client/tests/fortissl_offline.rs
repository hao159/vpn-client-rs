//! A Fortinet SSL VPN session against the in-repo fixture gateway, end to end through
//! `VpnClient`: password and token login, PPP negotiation, one TCP echo through the
//! unchanged network stack, and a disconnect that ends the link and the gateway session.
//!
//! The fixture shares this client's reading of an unpublished protocol, so passing
//! proves the client's own plumbing, not interop with a real FortiGate.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use vpn_client::{
    ConnectConfig, ConnectOptions, Error, OtpMode, PromptAnswer, PromptRequest, Prompter,
    TunnelConfig, VpnClient, prompt_channel,
};
use vpn_core::VpnError;
use vpn_fortissl::testing::{Gateway, INNER_PEER, PppScript, Script, SecondFactor};
use vpn_netstack::{NetStack, NetStackConfig};

#[path = "support/audit.rs"]
mod support;

use support::audit;

/// Upper bound for every test.
const LIMIT: Duration = Duration::from_secs(30);
const CODE: &str = "246810";
const ECHO_PORT: u16 = 7;

/// Runs a network stack at the fixture's inner peer address that echoes every TCP
/// stream accepted on [`ECHO_PORT`]. Returns once the listener is up.
async fn spawn_echo_peer(gw: &Gateway) {
    let packets = gw.inner_packets().expect("inner packets are taken once");
    let config = TunnelConfig {
        addresses: vec![format!("{INNER_PEER}/32").parse().expect("valid network")],
        dns: Vec::new(),
        mtu: 1354,
        routes: Vec::new(),
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let stack = NetStack::spawn(NetStackConfig::from_tunnel(&config), packets)
            .expect("spawn peer stack");
        let mut listener = stack.tcp_listen(ECHO_PORT).await.expect("listen");
        let _ = ready_tx.send(());
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    ready_rx.await.expect("peer listener starts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_login_tcp_echo_and_clean_disconnect() {
    timeout(LIMIT, async {
        let gw = Gateway::start(Script {
            second_factor: SecondFactor::Token { code: CODE.into() },
            ppp: PppScript {
                forward_inner: true,
                ..PppScript::default()
            },
            ..Script::default()
        })
        .await;
        spawn_echo_peer(&gw).await;

        let (prompter, mut answers) = prompt_channel(4);
        tokio::spawn(async move {
            while let Some(pending) = answers.requests.recv().await {
                assert!(matches!(pending.request, PromptRequest::Otp { .. }));
                answers.answer(pending.id, PromptAnswer::Text(String::from(CODE).into()));
            }
        });
        let mut options = ConnectOptions::default();
        options.session.prompter = Some(Arc::new(prompter) as Arc<dyn Prompter>);
        let shutdown_timeout = options.session.shutdown_timeout;

        let client = VpnClient::new();
        let config = ConnectConfig::FortiSsl(gw.config(gw.password_auth(OtpMode::None)));
        let debug = format!("{config:?}");
        assert!(!debug.contains(&Script::default().password), "{debug}");
        audit(&format!("endpoint/{}", gw.addr));
        audit("session-begin");
        let session = client.connect(config, options).await.expect("connect");

        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let stream = session
            .tcp_connect((INNER_PEER, ECHO_PORT).into())
            .await
            .expect("tcp connect");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write = async {
            writer.write_all(&data).await.expect("write");
            writer
        };
        let read = async {
            let mut echoed = vec![0u8; data.len()];
            reader.read_exact(&mut echoed).await.expect("read echo");
            echoed
        };
        let (writer, echoed) = tokio::join!(write, read);
        assert!(echoed == data, "the echo differs from what was sent");
        drop((reader, writer));

        let started = Instant::now();
        session.disconnect().await.expect("disconnect");
        audit("session-end");
        assert!(started.elapsed() < shutdown_timeout);
        // The Terminate-Request is best effort: the client waits for the Ack only briefly,
        // so on a loaded host the gateway may read the request after disconnect returns.
        let until = Instant::now() + Duration::from_secs(5);
        while gw.counters().lcp_terminates == 0 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let counters = gw.counters();
        assert_eq!(counters.tunnels, 1);
        assert_eq!(counters.lcp_terminates, 1);
        assert_eq!((counters.logins, counters.logouts), (1, 1));
        assert_eq!(gw.live_sessions(), 0);
    })
    .await
    .expect("test finishes in time");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_appended_code_without_a_prompter_fails_before_any_login() {
    timeout(LIMIT, async {
        let gw = Gateway::start(Script {
            second_factor: SecondFactor::Appended { code: CODE.into() },
            ..Script::default()
        })
        .await;
        let client = VpnClient::new();
        let config = ConnectConfig::FortiSsl(gw.config(gw.password_auth(OtpMode::Append)));
        let err = client
            .connect(config, ConnectOptions::default())
            .await
            .err()
            .expect("refused");
        assert!(matches!(err, Error::Vpn(VpnError::Config(_))), "{err}");
        assert_eq!(gw.counters().login_posts, 0);
    })
    .await
    .expect("test finishes in time");
}

#[test]
fn the_registry_lists_fortinet_ssl_vpn() {
    assert!(
        vpn_client::protocols()
            .iter()
            .any(|c| c.protocol == vpn_core::ProtocolKind::FortiSsl)
    );
}
