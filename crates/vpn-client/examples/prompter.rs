//! Interactive authentication with a [`ChannelPrompter`]: the application receives each
//! prompt on a channel and answers it. Uses a mock engine that asks for a password, so
//! it runs offline.
//!
//! Usage: `cargo run -p vpn-client-rs --features mock --example prompter`

use std::sync::Arc;
use std::time::Duration;

use vpn_client::{
    ConnectConfig, ConnectOptions, MockBehavior, MockEngine, PromptAnswer, PromptRequest,
    TunnelConfig, VpnClient, prompt_channel,
};
use vpn_core::SessionOptions;

type BoxError = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let (engine, _peers) = MockEngine::new(MockBehavior {
        fail_first: 0,
        connect_delay: Duration::ZERO,
        tunnel: TunnelConfig {
            addresses: vec!["10.0.0.2/24".parse()?],
            dns: Vec::new(),
            mtu: 1420,
            routes: Vec::new(),
        },
        prompts: vec![PromptRequest::Secret {
            label: "Password".into(),
        }],
    });
    let config = ConnectConfig::Mock(engine);

    // A configuration that may prompt is refused before any attempt without a prompter.
    assert!(config.needs_prompter());
    let (prompter, mut answers) = prompt_channel(4);
    tokio::spawn(async move {
        while let Some(pending) = answers.requests.recv().await {
            let answer = match pending.request {
                // A real application asks the user here.
                PromptRequest::Secret { label } => {
                    println!("prompt: {label}");
                    PromptAnswer::Text("correct horse".to_owned().into())
                }
                // Dismissing ends the attempt as cancelled.
                _ => PromptAnswer::Dismissed,
            };
            // False when the prompt was cancelled or answered meanwhile.
            answers.answer(pending.id, answer);
        }
    });

    let options = ConnectOptions {
        session: SessionOptions {
            prompter: Some(Arc::new(prompter)),
            // Time the user may take; it does not count against `connect_timeout`.
            interactive_timeout: Duration::from_secs(120),
            ..SessionOptions::default()
        },
    };
    let session = VpnClient::new().connect(config, options).await?;
    println!("connected {}", session.id());
    session.disconnect().await?;
    Ok(())
}
