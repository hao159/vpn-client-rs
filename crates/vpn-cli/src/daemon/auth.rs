//! Daemon authentication: the daemon proves it knows the per-daemon secret before a
//! client sends any request (ADR 0010).
//!
//! The client sends a random nonce; the daemon answers
//! `HMAC-SHA256(secret, CONTEXT || nonce)`. The daemon writes nothing before the nonce
//! arrives, and the client compares the tag in constant time.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::hmac;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Name of the secret file in the runtime directory.
pub const SECRET_FILE: &str = "daemon.secret";
/// Bytes of the secret, the nonce and the tag.
pub const SECRET_LEN: usize = 32;
/// Bytes of the client's nonce.
pub const NONCE_LEN: usize = 32;
/// Bytes of the daemon's tag.
pub const TAG_LEN: usize = 32;
/// Domain separation for the tag.
const CONTEXT: &[u8] = b"vpn-client-daemon/1";
/// Longest accepted secret file: 44 base64 characters plus a newline, with room.
const MAX_SECRET_FILE: usize = 64;
/// How long either side waits for the other's half of the exchange.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Path of the secret file in `dir`.
pub fn secret_path(dir: &Path) -> PathBuf {
    dir.join(SECRET_FILE)
}

/// Writes a new random secret to the runtime directory through a temporary file and a
/// rename, then reads it back through the checked reader so that a file the rule
/// refuses (for example a loose inherited ACL) stops the start. Only the instance lock
/// holder calls this.
pub fn write_secret(dir: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut secret = Zeroizing::new(vec![0u8; SECRET_LEN]);
    getrandom::fill(&mut secret).map_err(|e| format!("random secret: {e}"))?;
    let encoded = Zeroizing::new(STANDARD.encode(&*secret));
    let tmp = dir.join(format!("{SECRET_FILE}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    write_private(&tmp, encoded.as_bytes()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let path = secret_path(dir);
    std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    let read_back = read_secret(dir)?;
    if read_back != secret {
        return Err(format!("{} changed while it was written", path.display()));
    }
    Ok(secret)
}

/// Creates `path` (which must not exist) readable by its owner only, and writes `data`.
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// Reads and decodes the daemon secret through the checked secret-file reader.
pub fn read_secret(dir: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = secret_path(dir);
    let raw = vpn_client::platform::read_secret_file(&path, MAX_SECRET_FILE)
        .map_err(|e| e.to_string())?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| format!("{} is not base64 text", path.display()))?;
    let secret = Zeroizing::new(
        STANDARD
            .decode(text.trim())
            .map_err(|_| format!("{} is not base64 text", path.display()))?,
    );
    if secret.len() != SECRET_LEN {
        return Err(format!(
            "{} does not hold a {SECRET_LEN}-byte secret",
            path.display()
        ));
    }
    Ok(secret)
}

/// The daemon's answer to `nonce`.
pub fn tag(secret: &[u8], nonce: &[u8; NONCE_LEN]) -> [u8; TAG_LEN] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(CONTEXT);
    ctx.update(nonce);
    ctx.sign()
        .as_ref()
        .try_into()
        .expect("HMAC-SHA256 tags are 32 bytes")
}

/// Whether `tag` answers `nonce` under `secret`, compared in constant time.
pub fn verify(secret: &[u8], nonce: &[u8; NONCE_LEN], tag: &[u8; TAG_LEN]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut message = Vec::with_capacity(CONTEXT.len() + NONCE_LEN);
    message.extend_from_slice(CONTEXT);
    message.extend_from_slice(nonce);
    hmac::verify(&key, &message, tag).is_ok()
}

/// Daemon side: reads the client's nonce and writes the tag.
pub async fn prove<S>(stream: &mut S, secret: &[u8]) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0u8; NONCE_LEN];
    tokio::time::timeout(EXCHANGE_TIMEOUT, stream.read_exact(&mut nonce))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    stream.write_all(&tag(secret, &nonce)).await?;
    stream.flush().await
}

/// Client side: sends a fresh nonce and checks the daemon's tag. `Ok(false)` means the
/// peer answered but does not know the secret.
pub async fn challenge<S>(stream: &mut S, secret: &[u8]) -> io::Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    stream.write_all(&nonce).await?;
    stream.flush().await?;
    let mut answer = [0u8; TAG_LEN];
    tokio::time::timeout(EXCHANGE_TIMEOUT, stream.read_exact(&mut answer))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    Ok(verify(secret, &nonce, &answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_verify_only_under_the_same_secret_and_nonce() {
        let secret = [7u8; SECRET_LEN];
        let nonce = [1u8; NONCE_LEN];
        let t = tag(&secret, &nonce);
        assert!(verify(&secret, &nonce, &t));
        assert!(!verify(&[8u8; SECRET_LEN], &nonce, &t));
        assert!(!verify(&secret, &[2u8; NONCE_LEN], &t));
    }

    #[tokio::test]
    async fn the_exchange_succeeds_with_the_secret_and_fails_without_it() {
        for (daemon_secret, ok) in [([3u8; SECRET_LEN], true), ([4u8; SECRET_LEN], false)] {
            let (mut client, mut daemon) = tokio::io::duplex(256);
            let server = tokio::spawn(async move { prove(&mut daemon, &daemon_secret).await });
            assert_eq!(
                challenge(&mut client, &[3u8; SECRET_LEN])
                    .await
                    .expect("exchange"),
                ok
            );
            server.await.expect("join").expect("prove");
        }
    }

    #[test]
    fn written_secrets_read_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = write_secret(dir.path()).expect("write");
        assert_eq!(read_secret(dir.path()).expect("read"), secret);
        // A second daemon start replaces the file rather than failing on it.
        let second = write_secret(dir.path()).expect("rewrite");
        assert_ne!(second, secret);
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_file_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        write_secret(dir.path()).expect("write");
        std::fs::set_permissions(
            secret_path(dir.path()),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        let err = read_secret(dir.path()).expect_err("loose secret");
        assert!(err.contains("group/others"), "{err}");
    }
}
