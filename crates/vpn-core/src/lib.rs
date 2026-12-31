//! Core traits and types shared by vpn-client-rs protocol and network stack crates.
//!
//! The crate defines the protocol-agnostic engine contract ([`VpnEngine`]), the
//! session lifecycle ([`TunnelSession`]) and the packet channel between an engine
//! and a network stack.

pub mod capabilities;
pub mod deadline;
mod drops;
pub mod engine;
pub mod error;
#[cfg(feature = "mock")]
pub mod mock;
pub mod packet;
pub mod prompt;
pub mod recovery;
pub mod security;
pub mod session;
pub mod state;
pub mod tunnel;

pub use capabilities::{Capabilities, OperatingMode, ProtocolKind};
pub use deadline::ConnectDeadline;
#[doc(hidden)]
pub use drops::DropReport;
pub use engine::{EngineContext, EstablishedTunnel, VpnEngine};
pub use error::{Result, VpnError};
#[cfg(feature = "mock")]
pub use mock::{MockBehavior, MockEngine, MockPeers};
pub use packet::{
    DEFAULT_PACKET_CAPACITY, EnginePackets, MAX_IP_PACKET, NetstackPackets, REPLAY_WINDOW,
    ReplayWindow, inbound_allowed, ip_destination, ip_source, is_plausible_ip_packet,
    is_transient_udp_error, is_tunnel_unicast_v6, outbound_allowed, packet_channel, sanitize_text,
};
pub use prompt::{
    ChannelPrompter, OtpMode, PendingPrompt, PromptAnswer, PromptAnswers, PromptId, PromptRequest,
    Prompter, prompt_channel,
};
pub use recovery::{RecoveryPolicy, RecoveryStop};
pub use security::{LegacyMechanism, LegacyReporter, SecurityPolicy, SecurityWarning};
pub use session::{GenerationHandler, ReconnectPolicy, SessionId, SessionOptions, TunnelSession};
pub use state::{Direction, SessionEvent, SessionState};
pub use tunnel::{MIN_IPV6_MTU, TunnelConfig};
