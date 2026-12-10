//! Control-channel frames: a 4-byte big-endian length, then a JSON envelope
//! `{"v": 1, "body": ...}` of at most [`MAX_FRAME`] bytes.

use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Protocol version this build speaks. A frame with another version is refused.
pub const VERSION: u32 = 1;
/// Largest accepted frame body.
pub const MAX_FRAME: usize = 64 * 1024;

/// A profile, named by its profiles directory and its name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRef {
    /// Profile name (`<name>.toml`).
    pub profile: String,
    /// Absolute profiles directory, as the client resolved it.
    pub profiles_dir: PathBuf,
}

/// A request from a client to the daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Connect a profile, or report it when it is already up.
    Connect {
        /// The profile.
        target: ProfileRef,
    },
    /// List the sessions.
    Status,
    /// Disconnect one profile, or every session when `target` is `None`.
    Disconnect {
        /// The profile, or `None` for all.
        target: Option<ProfileRef>,
    },
    /// Connect a profile if needed and relay a loopback listener through it for as long
    /// as this control stream stays open.
    ProxyAttach {
        /// The profile.
        target: ProfileRef,
        /// Loopback address to listen on.
        listen: SocketAddr,
        /// Address inside the tunnel to relay to.
        remote: SocketAddr,
        /// Maximum concurrent relayed connections.
        max_connections: NonZeroU16,
    },
    /// Disconnect every session and exit.
    Shutdown,
}

/// Netstack packet drops of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drops {
    /// Packets dropped on the way from the tunnel to sockets.
    pub inbound: u64,
    /// Packets dropped on the way from sockets to the tunnel.
    pub outbound: u64,
}

/// One session as the daemon reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// Profile name.
    pub profile: String,
    /// Canonical profiles directory.
    pub profiles_dir: String,
    /// Session id inside the daemon.
    pub session_id: String,
    /// Session state, in snake case (`connected`, `reconnecting`, ...).
    pub state: String,
    /// Seconds since the session was connected.
    pub uptime_s: u64,
    /// Netstack drop counters.
    pub netstack_drops: Drops,
}

/// Which exit code class a daemon error maps to in the CLI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// A usage or profile error (exit 2).
    Usage,
    /// Any other failure (exit 1).
    Runtime,
}

/// A response from the daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// The profile is connected; `already` when it was connected before this request.
    Connected {
        /// The session.
        session: SessionInfo,
        /// True when the session existed before the request.
        already: bool,
    },
    /// Every session.
    Sessions {
        /// The sessions, sorted by profile name.
        sessions: Vec<SessionInfo>,
    },
    /// The profiles that were disconnected.
    Disconnected {
        /// Profile names.
        profiles: Vec<String>,
    },
    /// The proxy listener is up; it lives until the control stream closes.
    ProxyListening {
        /// The bound address.
        listen: SocketAddr,
        /// The session it relays through.
        session: SessionInfo,
    },
    /// The daemon is shutting down.
    ShuttingDown,
    /// The request failed.
    Error {
        /// Exit code class.
        class: ErrorClass,
        /// Message for the user.
        message: String,
    },
}

/// The JSON envelope of every frame.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    v: u32,
    body: T,
}

/// Only the version field, read before the body so that an unknown version is
/// reported as such rather than as a parse error.
#[derive(Deserialize)]
struct VersionOnly {
    v: u32,
}

/// Writes one frame holding `body`.
pub async fn write_frame<W, T>(writer: &mut W, body: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(&Envelope { v: VERSION, body }).map_err(io::Error::other)?;
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control frame too large",
        ));
    }
    let len = u32::try_from(bytes.len()).expect("frame fits in u32");
    let mut frame = Vec::with_capacity(4 + bytes.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&bytes);
    writer.write_all(&frame).await?;
    writer.flush().await
}

/// Why [`read_frame`] returned no body.
#[derive(Debug)]
pub enum FrameError {
    /// The stream ended cleanly before a frame started.
    Closed,
    /// The stream failed or ended inside a frame.
    Io(io::Error),
    /// The announced length is over [`MAX_FRAME`].
    TooLarge(usize),
    /// The frame carries a protocol version this build does not speak.
    Version(u32),
    /// The frame is not a valid envelope for the expected body.
    Malformed(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Closed => f.write_str("control stream closed"),
            FrameError::Io(e) => write!(f, "control stream: {e}"),
            FrameError::TooLarge(len) => {
                write!(f, "control frame of {len} bytes exceeds {MAX_FRAME}")
            }
            FrameError::Version(v) => write!(
                f,
                "unsupported control protocol version {v} (this build speaks {VERSION})"
            ),
            FrameError::Malformed(e) => write!(f, "malformed control frame: {e}"),
        }
    }
}

/// Reads one frame and decodes its body.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len = [0u8; 4];
    let mut filled = 0;
    while filled < len.len() {
        match reader.read(&mut len[filled..]).await {
            Ok(0) if filled == 0 => return Err(FrameError::Closed),
            Ok(0) => {
                return Err(FrameError::Io(io::ErrorKind::UnexpectedEof.into()));
            }
            Ok(n) => filled += n,
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut bytes = vec![0u8; len];
    reader
        .read_exact(&mut bytes)
        .await
        .map_err(FrameError::Io)?;
    let version: VersionOnly =
        serde_json::from_slice(&bytes).map_err(|e| FrameError::Malformed(e.to_string()))?;
    if version.v != VERSION {
        return Err(FrameError::Version(version.v));
    }
    let envelope: Envelope<T> =
        serde_json::from_slice(&bytes).map_err(|e| FrameError::Malformed(e.to_string()))?;
    Ok(envelope.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> ProfileRef {
        ProfileRef {
            profile: "company".into(),
            profiles_dir: PathBuf::from("/profiles"),
        }
    }

    #[tokio::test]
    async fn frames_round_trip() {
        let requests = [
            Request::Connect { target: target() },
            Request::Status,
            Request::Disconnect { target: None },
            Request::Disconnect {
                target: Some(target()),
            },
            Request::ProxyAttach {
                target: target(),
                listen: "127.0.0.1:1".parse().unwrap(),
                remote: "10.0.0.1:2".parse().unwrap(),
                max_connections: NonZeroU16::new(4).unwrap(),
            },
            Request::Shutdown,
        ];
        for request in requests {
            let mut buf = Vec::new();
            write_frame(&mut buf, &request).await.expect("write");
            let decoded: Request = read_frame(&mut buf.as_slice()).await.expect("read");
            assert_eq!(decoded, request);
        }
    }

    #[tokio::test]
    async fn oversized_frames_are_refused_before_reading_the_body() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(MAX_FRAME as u32 + 1).to_be_bytes());
        let err = read_frame::<_, Request>(&mut buf.as_slice())
            .await
            .expect_err("too large");
        assert!(matches!(err, FrameError::TooLarge(_)), "{err}");
    }

    #[tokio::test]
    async fn unknown_versions_are_refused() {
        let body = br#"{"v":2,"body":{"op":"status"}}"#;
        let mut buf = (body.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(body);
        let err = read_frame::<_, Request>(&mut buf.as_slice())
            .await
            .expect_err("version 2");
        assert!(matches!(err, FrameError::Version(2)), "{err}");
    }

    #[tokio::test]
    async fn truncated_frames_and_garbage_are_errors() {
        let mut buf = 10u32.to_be_bytes().to_vec();
        buf.extend_from_slice(b"{\"v\":1");
        let err = read_frame::<_, Request>(&mut buf.as_slice())
            .await
            .expect_err("truncated body");
        assert!(matches!(err, FrameError::Io(_)), "{err}");

        let err = read_frame::<_, Request>(&mut [0u8, 0].as_slice())
            .await
            .expect_err("truncated length");
        assert!(matches!(err, FrameError::Io(_)), "{err}");

        let err = read_frame::<_, Request>(&mut [].as_slice())
            .await
            .expect_err("closed");
        assert!(matches!(err, FrameError::Closed), "{err}");

        let body = br#"{"v":1,"body":{"op":"format_disk"}}"#;
        let mut buf = (body.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(body);
        let err = read_frame::<_, Request>(&mut buf.as_slice())
            .await
            .expect_err("unknown op");
        assert!(matches!(err, FrameError::Malformed(_)), "{err}");
    }
}
