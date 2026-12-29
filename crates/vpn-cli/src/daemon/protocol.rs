//! Control-channel frames: a 4-byte big-endian length, then a JSON envelope
//! `{"v": 2, "body": ...}` of at most [`MAX_FRAME`] bytes.
//!
//! A client sends one [`Request`] and reads one final [`Response`]. Between a `Connect`
//! or `ProxyAttach` request and its final response, the daemon may send
//! [`Response::Prompt`] and [`Response::PromptCancel`] frames, and the client answers
//! with [`PromptReply`] frames. A prompt answer is the only secret on the channel: it is
//! held in [`SecretText`], and frame buffers are zeroized.

use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::PathBuf;

use secrecy::SecretString;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Protocol version this build speaks. A frame with another version is refused.
pub const VERSION: u32 = 2;
/// The version before prompts were relayed. A client still sends its `Shutdown` frame
/// to stop a daemon of an older build.
pub const VERSION_1: u32 = 1;
/// Largest accepted frame body.
pub const MAX_FRAME: usize = 64 * 1024;

/// A profile, named by its profiles directory and its name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRef {
    /// Profile name (`<name>.toml`).
    pub profile: String,
    /// Absolute profiles directory, as the client resolved it.
    pub profiles_dir: PathBuf,
    /// Whether its password files may lie outside `profiles_dir`; read when it connects.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_outside_secrets: bool,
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
    /// Session state, in snake case (`connected`, `reconnecting`, `failed`, ...).
    pub state: String,
    /// Seconds since the session was connected.
    pub uptime_s: u64,
    /// Netstack drop counters.
    pub netstack_drops: Drops,
    /// Protocol of the session: `wireguard`, `openvpn`, `ipsec`, `sstp`,
    /// `l2tp` (or `mock` in tests).
    pub protocol: String,
    /// Why the session failed, once it has; `None` while it is up.
    pub last_error: Option<String>,
    /// Names of the legacy mechanisms the session has used since it started, as in a
    /// profile's `allow_legacy`; empty without that opt-in.
    #[serde(default)]
    pub legacy_mechanisms: Vec<String>,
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
    /// Not a final response: the connect needs the user to enter something. The client
    /// answers with [`PromptReply::PromptAnswer`] or [`PromptReply::PromptDismiss`].
    Prompt {
        /// Identifies the prompt on this stream.
        id: u64,
        /// What is asked for.
        kind: PromptKind,
        /// The profile being connected.
        profile: String,
        /// The server the profile configures.
        remote: String,
        /// What to enter. Engines build it from server-influenced text, so the client
        /// sanitizes it and prints it after a prefix of its own.
        label: String,
    },
    /// Not a final response: prompt `id` is no longer wanted (it timed out, or its
    /// connect attempt ended).
    PromptCancel {
        /// The prompt.
        id: u64,
    },
}

/// What a [`Response::Prompt`] asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptKind {
    /// A password or another secret.
    Secret,
    /// A one-time code.
    Otp,
}

/// A client's reply to a [`Response::Prompt`]. `Debug` never shows the answer.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PromptReply {
    /// The text the user entered.
    PromptAnswer {
        /// The prompt answered.
        id: u64,
        /// The answer.
        text: SecretText,
    },
    /// The user declined to answer; the connect attempt ends as cancelled.
    PromptDismiss {
        /// The prompt dismissed.
        id: u64,
    },
}

/// The `op` values of [`PromptReply`]. A frame naming one may hold a secret, so its
/// parse errors are replaced by a fixed text.
const PROMPT_OPS: [&str; 2] = ["prompt_answer", "prompt_dismiss"];

/// Parse error text of a frame whose `op` is a [`PromptReply`] (`prompt_answer` or
/// `prompt_dismiss`).
pub const MALFORMED_PROMPT_REPLY: &str = "invalid prompt reply";

/// A secret the user entered: zeroized on drop, never shown by `Debug`.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Wraps `text`, which is zeroized when this value is dropped.
    pub fn new(text: Zeroizing<String>) -> Self {
        SecretText(text)
    }

    /// The text.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// A copy in a [`SecretString`], allocated at its exact length so that boxing it
    /// leaves no unzeroized copy behind.
    pub fn to_secret(&self) -> SecretString {
        let mut owned = String::with_capacity(self.0.len());
        owned.push_str(&self.0);
        SecretString::from(owned)
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText(<redacted>)")
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| SecretText(Zeroizing::new(text)))
    }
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

/// Writes one frame holding `body`, at this build's [`VERSION`].
pub async fn write_frame<W, T>(writer: &mut W, body: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_at(writer, VERSION, body).await
}

/// Writes one frame holding `body` with protocol version `version`: [`VERSION`], or an
/// older one to answer or stop a peer of an older build. The buffers are zeroized, since
/// a prompt answer passes through them.
pub async fn write_frame_at<W, T>(writer: &mut W, version: u32, body: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = Zeroizing::new(
        serde_json::to_vec(&Envelope { v: version, body }).map_err(io::Error::other)?,
    );
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control frame too large",
        ));
    }
    let len = u32::try_from(bytes.len()).expect("frame fits in u32");
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + bytes.len()));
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

/// Reads one frame of this build's [`VERSION`] and decodes its body.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_at(reader, VERSION).await
}

/// Reads one frame that must carry protocol version `version` and decodes its body.
pub async fn read_frame_at<R, T>(reader: &mut R, version: u32) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    match read_first_byte(reader).await? {
        Some(first) => read_frame_rest(first, reader, version).await,
        None => Err(FrameError::Closed),
    }
}

/// Reads the first byte of the next frame: `None` when the stream has ended.
pub async fn read_first_byte<R>(reader: &mut R) -> Result<Option<u8>, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first).await {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(first[0])),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
}

/// Reads the rest of a frame whose first byte, `first`, was already read, and decodes
/// its body; the frame must carry protocol version `version`.
pub async fn read_frame_rest<R, T>(first: u8, reader: &mut R, version: u32) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len = [first, 0, 0, 0];
    reader
        .read_exact(&mut len[1..])
        .await
        .map_err(FrameError::Io)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    reader
        .read_exact(&mut bytes)
        .await
        .map_err(FrameError::Io)?;
    let malformed = |e: serde_json::Error| {
        if names_a_prompt_op(&bytes) {
            // serde's message can quote a value, and here that may be the answer.
            FrameError::Malformed(MALFORMED_PROMPT_REPLY.into())
        } else {
            FrameError::Malformed(e.to_string())
        }
    };
    let found: VersionOnly = serde_json::from_slice(&bytes).map_err(malformed)?;
    if found.v != version {
        return Err(FrameError::Version(found.v));
    }
    let envelope: Envelope<T> = serde_json::from_slice(&bytes).map_err(malformed)?;
    Ok(envelope.body)
}

/// Whether a frame names one of the [`PROMPT_OPS`]. Only the `op` value is kept.
fn names_a_prompt_op(bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Body {
        op: Option<String>,
    }
    #[derive(Deserialize)]
    struct Probe {
        body: Option<Body>,
    }
    match serde_json::from_slice::<Probe>(bytes) {
        Ok(Probe {
            body: Some(Body { op: Some(op) }),
        }) => PROMPT_OPS.contains(&op.as_str()),
        Ok(_) => false,
        // Not even loosely JSON: treat any mention of a prompt op as one.
        Err(_) => PROMPT_OPS
            .iter()
            .any(|op| bytes.windows(op.len()).any(|w| w == op.as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> ProfileRef {
        ProfileRef {
            profile: "company".into(),
            profiles_dir: PathBuf::from("/profiles"),
            allow_outside_secrets: false,
        }
    }

    /// A frame holding the JSON `body`, with the length prefix.
    fn raw_frame(body: &str) -> Vec<u8> {
        let mut buf = (body.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(body.as_bytes());
        buf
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
    async fn prompt_frames_round_trip() {
        let responses = [
            Response::Prompt {
                id: 7,
                kind: PromptKind::Secret,
                profile: "company".into(),
                remote: "vpn.example.com:1194".into(),
                label: "OpenVPN password for alice".into(),
            },
            Response::Prompt {
                id: 8,
                kind: PromptKind::Otp,
                profile: "company".into(),
                remote: "192.0.2.1:4500".into(),
                label: "One-time code for the VPN".into(),
            },
            Response::PromptCancel { id: 8 },
        ];
        for response in responses {
            let mut buf = Vec::new();
            write_frame(&mut buf, &response).await.expect("write");
            let decoded: Response = read_frame(&mut buf.as_slice()).await.expect("read");
            assert_eq!(decoded, response);
        }

        let mut buf = Vec::new();
        let answer = PromptReply::PromptAnswer {
            id: 7,
            text: SecretText::new(Zeroizing::new("hunter2-relay".into())),
        };
        write_frame(&mut buf, &answer).await.expect("write");
        write_frame(&mut buf, &PromptReply::PromptDismiss { id: 8 })
            .await
            .expect("write");
        let mut reader = buf.as_slice();
        match read_frame(&mut reader).await.expect("read answer") {
            PromptReply::PromptAnswer { id: 7, text } => assert_eq!(text.expose(), "hunter2-relay"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            read_frame(&mut reader).await.expect("read dismiss"),
            PromptReply::PromptDismiss { id: 8 }
        ));
    }

    #[test]
    fn debug_never_shows_an_answer() {
        let answer = PromptReply::PromptAnswer {
            id: 1,
            text: SecretText::new(Zeroizing::new("hunter2-relay".into())),
        };
        let shown = format!("{answer:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("redacted"), "{shown}");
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

    /// An older client meets a newer daemon and the other way round: each side refuses
    /// the other's frames by version, and a frame of the other version names it.
    #[tokio::test]
    async fn other_versions_are_refused_in_both_directions() {
        for other in [VERSION_1, VERSION + 1] {
            let mut buf = Vec::new();
            write_frame_at(&mut buf, other, &Request::Status)
                .await
                .expect("write");
            let err = read_frame::<_, Request>(&mut buf.as_slice())
                .await
                .expect_err("other version");
            assert!(matches!(err, FrameError::Version(v) if v == other), "{err}");
        }
        let mut buf = Vec::new();
        write_frame(&mut buf, &Request::Status)
            .await
            .expect("write");
        let err = read_frame_at::<_, Request>(&mut buf.as_slice(), VERSION_1)
            .await
            .expect_err("a version 1 reader");
        assert!(matches!(err, FrameError::Version(VERSION)), "{err}");
    }

    /// The `Shutdown` frame sent to a daemon of an older build is exactly what that
    /// build reads.
    #[tokio::test]
    async fn the_version_1_shutdown_frame_matches_the_old_wire_format() {
        let mut buf = Vec::new();
        write_frame_at(&mut buf, VERSION_1, &Request::Shutdown)
            .await
            .expect("write");
        assert_eq!(buf, raw_frame(r#"{"v":1,"body":{"op":"shutdown"}}"#));
    }

    #[tokio::test]
    async fn truncated_frames_and_garbage_are_errors() {
        let mut buf = 10u32.to_be_bytes().to_vec();
        buf.extend_from_slice(format!("{{\"v\":{VERSION}").as_bytes());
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

        let buf = raw_frame(&format!(
            r#"{{"v":{VERSION},"body":{{"op":"format_disk"}}}}"#
        ));
        let err = read_frame::<_, Request>(&mut buf.as_slice())
            .await
            .expect_err("unknown op");
        assert!(matches!(err, FrameError::Malformed(_)), "{err}");
    }

    /// A malformed prompt reply never has its values quoted back, whatever is wrong
    /// with it and whichever body type the reader expected.
    #[tokio::test]
    async fn malformed_prompt_replies_are_reported_without_their_values() {
        let secret = "hunter2-relay";
        let bodies = [
            format!(r#"{{"v":{VERSION},"body":{{"op":"prompt_answer","id":"{secret}"}}}}"#),
            format!(
                r#"{{"v":{VERSION},"body":{{"op":"prompt_answer","id":1,"text":"{secret}","x":1}}}}"#
            ),
            format!(r#"{{"v":{VERSION},"body":{{"op":"prompt_dismiss","id":"{secret}"}}}}"#),
            format!(r#"{{"v":{VERSION},"body":{{"op":"prompt_answer","id":1,"text":"{secret}""#),
            format!(r#"{{"v":"{secret}","body":{{"op":"prompt_answer"}}}}"#),
        ];
        for body in bodies {
            let buf = raw_frame(&body);
            let err = read_frame::<_, PromptReply>(&mut buf.as_slice())
                .await
                .expect_err("malformed");
            assert!(
                matches!(&err, FrameError::Malformed(m) if m == MALFORMED_PROMPT_REPLY),
                "{body}: {err}"
            );
            let err = read_frame::<_, Request>(&mut buf.as_slice())
                .await
                .expect_err("not a request");
            assert!(!err.to_string().contains(secret), "{body}: {err}");
        }
    }
}
