//! Builds a WireGuard configuration in code instead of loading a profile, and opens a
//! TCP connection through the tunnel.
//!
//! Usage: `cargo run -p vpn-client-rs --example config_in_code -- <private-key-file>
//! <tunnel-address> <peer-public-key> <endpoint> <remote-addr>`

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use vpn_client::{
    ConnectConfig, ConnectOptions, PeerConfig, PrivateKey, PublicKey, VpnClient, WireGuardConfig,
};

type BoxError = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [key_file, address, peer_key, endpoint, remote] = args.as_slice() else {
        return Err("usage: config_in_code <private-key-file> <tunnel-address> <peer-public-key> <endpoint> <remote-addr>".into());
    };
    let private_key = PrivateKey::from_base64(std::fs::read_to_string(key_file)?.trim())?;

    // The constructor takes what every tunnel needs; the other fields have defaults.
    let mut peer = PeerConfig::new(
        PublicKey::from_base64(peer_key)?,
        endpoint,
        vec!["0.0.0.0/0".parse()?],
    );
    peer.persistent_keepalive = Some(25);
    let mut config = WireGuardConfig::new(private_key, vec![address.parse()?], peer);
    config.dns = vec!["10.99.0.1".parse()?];

    let mut options = ConnectOptions::default();
    options.session.connect_timeout = Duration::from_secs(10);
    let session = VpnClient::new()
        .connect(ConnectConfig::WireGuard(config), options)
        .await?;
    let mut stream = session.tcp_connect(remote.parse()?).await?;
    stream.write_all(b"hello\n").await?;
    drop(stream);
    session.disconnect().await?;
    Ok(())
}
