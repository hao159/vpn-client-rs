//! Relays loopback TCP connections to one address inside a session, for both the
//! daemon's attached proxies and `proxy --foreground`.

use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use vpn_client::Session;

/// Accepts and relays connections until `stop` completes, then stops every relay task.
pub async fn serve(
    listener: &TcpListener,
    session: &Arc<Session>,
    remote: SocketAddr,
    max_connections: NonZeroU16,
    stop: impl Future<Output = ()>,
) {
    tokio::pin!(stop);
    let permits = Arc::new(Semaphore::new(usize::from(max_connections.get())));
    let mut relays = JoinSet::new();
    loop {
        let permit = tokio::select! {
            () = &mut stop => break,
            Some(_) = relays.join_next(), if !relays.is_empty() => continue,
            permit = Arc::clone(&permits).acquire_owned() => {
                permit.expect("semaphore is never closed")
            }
        };
        let (mut local, peer) = tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::info!(error = %e, "accept failed");
                    // Persistent errors such as EMFILE would otherwise spin.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let session = Arc::clone(session);
        relays.spawn(async move {
            let _permit = permit;
            let result = match session.tcp_connect(remote).await {
                Ok(mut tunneled) => tokio::io::copy_bidirectional(&mut local, &mut tunneled)
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            if let Err(error) = result {
                tracing::info!(%peer, %error, "connection ended with an error");
            }
        });
    }
    relays.shutdown().await;
}
