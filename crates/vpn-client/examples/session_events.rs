//! Connects a WireGuard profile with custom timeouts and opt-in rebinding, prints the
//! session's events and state changes, and stops on Ctrl-C through the parent
//! cancellation token.
//!
//! Usage: `cargo run --example session_events -- <profiles-dir> <profile>`

use std::path::PathBuf;
use std::time::Duration;

use vpn_client::{
    CancellationToken, ConnectOptions, Profile, ReconnectPolicy, SessionEvent, VpnClient,
};

type BoxError = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, name] = args.as_slice() else {
        return Err("usage: session_events <profiles-dir> <profile>".into());
    };
    let config = Profile::load(&PathBuf::from(dir), name)?.into_connect_config()?;

    // Cancelling `cancel` ends the session, also while it is still connecting.
    let cancel = CancellationToken::new();
    let mut options = ConnectOptions::default();
    options.session.connect_timeout = Duration::from_secs(10);
    options.session.reconnect =
        ReconnectPolicy::new(5, Duration::from_secs(1), Duration::from_secs(16));
    options.session.cancel = cancel.clone();
    let ctrl_c = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        ctrl_c.cancel();
    });

    // `connect_rebinding` replaces an expired WireGuard tunnel on the same session;
    // sockets opened before the replacement fail closed and must be reopened.
    let mut session = VpnClient::new().connect_rebinding(config, options).await?;
    let mut events = session.take_events().ok_or("events already taken")?;
    let mut state = session.watch_state();
    loop {
        tokio::select! {
            Some(event) = events.recv() => match event {
                SessionEvent::HandshakeCompleted => println!("handshake completed"),
                SessionEvent::ConnectionExpired => println!("connection expired"),
                other => println!("event: {other:?}"),
            },
            changed = state.changed() => {
                if changed.is_err() {
                    break;
                }
                let now = *state.borrow_and_update();
                println!("state: {now:?}");
            }
            () = cancel.cancelled() => break,
        }
    }
    println!("final state: {:?}", session.state());
    session.disconnect().await?;
    Ok(())
}
