# MASTER PROMPT — vpn-client-rs

You are a Principal Rust Engineer, VPN Protocol Engineer, Network Stack Architect, and Security Engineer.

Your mission is to bootstrap a new independent open-source Rust project named **vpn-client-rs**.

This is a serious, long-term, multi-protocol VPN client library, not a toy VPN implementation or a wrapper around command-line VPN tools.

## 1. Project Vision

Build a modular, cross-platform Rust VPN client library supporting multiple VPN protocols through one unified API.

Target protocols:

- WireGuard
- IPsec / IKEv2
- Fortinet IPsec / IKEv2 compatibility
- Fortinet SSL VPN (legacy PPP-over-TLS)
- OpenVPN (UDP/TCP)
- Extensible architecture for other protocols such as SSTP, L2TP/IPsec, AnyConnect-compatible protocols, and future implementations.

The defining feature is **Application-Scoped VPN Connectivity**.

Applications should be able to establish TCP/UDP connections through a selected VPN session without changing the host operating system's default gateway, routing table, or DNS configuration.

Example use cases:

- Database clients connecting to private databases
- DevOps tools accessing multiple company networks
- Applications using several VPNs simultaneously
- Development tools connecting to overlapping private CIDR ranges
- Embedded VPN connectivity in other Rust applications

The library must remain completely independent of Vela Studio, Tauri, React, or any specific UI framework.

## 2. Core Design Philosophy

Follow these principles:

1. Library-first, CLI-second, GUI-independent.
2. Protocol-agnostic public APIs.
3. Async-first with Tokio.
4. Rust-native architecture.
5. Application-level VPN isolation by default.
6. Multiple concurrent VPN sessions.
7. No administrator/root privileges for supported userspace-only modes.
8. No system-wide routing changes by default.
9. Security-first and fail-closed behavior.
10. Small, well-defined, independently testable components.
11. Use mature, audited cryptographic implementations wherever practical.
12. Never implement custom cryptographic primitives.
13. Do not claim protocol compatibility without verification.
14. Support Windows, macOS, and Linux as architectural targets.
15. Use feature flags to control optional protocols and dependencies.

Do not attempt to implement every VPN protocol in the first milestone.

Build an extensible foundation, then prove it with one working protocol.

## 3. Reference Project Research

Study these projects before designing the architecture:

Primary architecture reference:

https://github.com/GarageDeveloper/omnitun

Additional references:

https://github.com/smoltcp-rs/smoltcp

https://github.com/aramperes/onetun

https://docs.rs/tokio-wireguard/

https://github.com/cloudflare/boringtun

https://github.com/adrienverge/openfortivpn

Research additional maintained Rust libraries for IKEv2/IPsec, OpenVPN, userspace packet handling, and async networking.

For Omnitun, examine:

- Workspace and crate boundaries
- VPN engine abstraction
- Protocol-specific implementations
- Authentication and session lifecycle
- Packet exchange architecture
- Separation between protocol and platform functionality
- Connection configuration
- Error handling
- Security assumptions and compatibility limitations
- Tests and documentation

**Important:**

Use Omnitun as an architectural reference, not as a repository to clone.

Do not blindly copy its code, APIs, layouts, abstractions, or security assumptions.

Evaluate which parts are reusable, which need redesign, and which are unsuitable for application-scoped userspace networking.

Check dependency licenses, maintenance status, portability, and security implications before adoption.

Record findings in `docs/research/`.

## 4. Architecture Requirements

Separate the following responsibilities:

### A. VPN Protocol Engines

Each protocol engine owns:

- Authentication and handshake
- Session establishment
- Cryptographic transport
- Packet encryption/decryption
- Rekeying and keepalive
- Protocol-specific configuration
- Connection lifecycle
- Protocol-specific error handling

Protocol implementations must not directly modify OS routing or DNS.

Prefer an abstraction in which a successful VPN session exposes an asynchronous bidirectional IP-packet channel.

Distinguish packet-based VPN engines from socket/proxy-based transports where necessary.

### B. Userspace Network Stack

Investigate smoltcp and alternative Rust userspace network stacks.

Responsibilities:

- Virtual network interfaces entirely in userspace
- TCP connections
- UDP sockets where supported
- IP packet processing
- MTU handling
- IP configuration
- Tunnel-scoped DNS resolution
- Independent networking state per VPN session

Do not create kernel TUN/TAP interfaces in the default application-scoped mode.

The userspace stack must be reusable across multiple VPN protocol engines.

### C. Session Manager

Support:

- Multiple concurrent VPN sessions
- Session lifecycle and state transitions
- Connection cancellation
- Graceful shutdown
- Reconnection and backoff
- Timeout handling
- Health monitoring
- Session-scoped DNS
- Independent virtual network stacks
- Resource cleanup
- No unintended traffic fallback

Each session should have its own isolated networking context.

Overlapping network ranges must be supported by explicit session selection.

Example:

VPN A: 192.168.1.0/24

VPN B: 192.168.1.0/24

Applications must be able to connect to the same destination IP through either VPN without ambiguity.

### D. Public Rust API

Design a clean and ergonomic public API.

Desired usage (illustrative, not an existing API):

```rust
let client = VpnClient::builder()
    .protocol(VpnProtocol::WireGuard)
    .config(config)
    .build()?;

let session = client.connect().await?;

let mut stream = session
    .tcp_connect("10.10.0.5:5432")
    .await?;
```

Multi-session example:

```rust
let company = manager.connect(company_config).await?;
let warehouse = manager.connect(warehouse_config).await?;

let db_a = company.tcp_connect("192.168.1.10:5432").await?;
let db_b = warehouse.tcp_connect("192.168.1.10:27017").await?;
```

These APIs are conceptual.

You may improve them based on Rust async best practices.

Requirements:

- Structured error types
- Strongly typed configuration
- Cancellation-safe operations
- Explicit session ownership
- AsyncRead/AsyncWrite-compatible TCP streams
- UDP support where feasible
- Useful status and diagnostic events
- No unnecessary internal implementation details exposed

Do not force every protocol into an incorrect shared abstraction.

## 5. Proposed Workspace Structure

Design and evaluate this structure:

```text
vpn-client-rs/
├── Cargo.toml
├── rust-toolchain.toml
├── README.md
├── LICENSE-MIT
├── LICENSE-APACHE
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── .github/
│   └── workflows/
│
├── crates/
│   ├── vpn-client/
│   │   └── Public API
│   │
│   ├── vpn-core/
│   │   └── Shared types, engine traits,
│   │       sessions, errors, lifecycle
│   │
│   ├── vpn-netstack/
│   │   └── Userspace TCP/IP stack
│   │
│   ├── vpn-dns/
│   │   └── Tunnel-scoped DNS
│   │
│   ├── vpn-wireguard/
│   │   └── WireGuard implementation
│   │
│   ├── vpn-ipsec/
│   │   └── IKEv2 / ESP implementation
│   │
│   ├── vpn-fortinet/
│   │   └── Fortinet-specific protocol,
│   │       auth and compatibility
│   │
│   ├── vpn-openvpn/
│   │   └── OpenVPN implementation
│   │
│   └── vpn-cli/
│       └── CLI application
│
├── examples/
│   ├── wireguard_tcp.rs
│   ├── tcp_proxy.rs
│   └── multi_session.rs
│
├── tests/
│   ├── integration/
│   ├── fixtures/
│   └── interoperability/
│
└── docs/
    ├── ARCHITECTURE.md
    ├── ROADMAP.md
    ├── PROTOCOL_MATRIX.md
    ├── SECURITY_MODEL.md
    ├── research/
    └── adr/
```

This is a suggested architecture, not a mandatory layout.

Challenge it before implementation.

Avoid unnecessary micro-crates and circular dependencies.

Prefer simple boundaries over premature abstraction.

## 6. Unified Protocol Engine

Investigate a shared interface similar to:

```rust
#[async_trait]
pub trait VpnEngine: Send + Sync {
    async fn connect(&mut self) -> Result<SessionInfo>;

    async fn disconnect(&mut self) -> Result<()>;

    fn status(&self) -> VpnStatus;
}
```

However, lifecycle management alone is insufficient.

The design must also cover:

- Bidirectional IP packet transport
- Packet ownership
- Bounded channels and backpressure
- Session cancellation
- Connection events
- Authentication interactions
- Assigned IP address and DNS configuration
- Rekey events
- Transport shutdown
- Protocol capability discovery

Consider separating control-plane and data-plane abstractions.

Do not assume all VPN protocols return exactly the same network configuration.

## 7. Operating Modes

Architecturally support two modes:

### Mode A — Userspace / Application-Scoped

**Highest priority.**

- No TUN/TAP dependency
- No operating-system route changes
- No system DNS modifications
- No administrator/root privileges where the transport supports this
- Direct access to TCP/UDP through the VPN session
- Concurrent independent sessions

### Mode B — System VPN

Optional future mode.

- TUN/TAP interface
- Native routing
- System-level DNS handling
- Explicit user consent and elevated permissions when necessary

Keep Mode B completely separate from Mode A.

Do not let platform integration leak into the protocol engines.

A protocol must explicitly report which modes it supports.

## 8. Security Requirements

This library handles sensitive credentials and encrypted network traffic.

Treat security as a core architectural constraint.

Requirements:

- Verify server identity and certificates.
- No insecure TLS defaults.
- Never silently disable certificate verification.
- No default fallback to direct networking.
- No unexpected DNS leakage.
- Protect private keys and authentication tokens.
- Use `secrecy` and `zeroize` where appropriate.
- Never log plaintext credentials or key material.
- Avoid secrets in CLI arguments.
- Prevent unbounded packet buffering and memory allocation.
- Validate packet lengths and protocol state transitions.
- Use bounded queues and explicit timeouts.
- Handle malformed packets without crashing.
- Add parser fuzzing where valuable.
- Test session cancellation and resource cleanup.
- Document unsupported authentication methods honestly.
- Avoid implementing cryptographic algorithms manually.

Support authorized enterprise authentication workflows, including interactive MFA and SSO when implemented.

Do not bypass endpoint compliance, MFA, access controls, or organizational security policies.

Before production use, identify areas requiring independent security review.

## 9. Protocol Roadmap

### Phase 0 — Research and Architecture

Research Omnitun and candidate dependencies.

Produce:

- Architecture proposal
- Protocol feature matrix
- Dependency and license audit
- Threat model
- Major technical risks
- Design decisions / ADRs
- Milestone plan

### Phase 1 — Core Foundation

Implement:

- Cargo workspace
- Public API foundation
- Protocol registry
- Configuration model
- Session manager
- Event and error model
- Mock packet transport
- Userspace netstack abstraction
- Unit and integration test infrastructure

Keep it compiling and testable.

### Phase 2 — WireGuard MVP

Implement one real, end-to-end application-scoped WireGuard session.

Prefer existing maintained WireGuard implementations over custom cryptography.

Success criteria:

- Connect to a real WireGuard peer
- Perform successful handshake
- Exchange encrypted packets
- Create a virtual TCP connection
- Connect to an authorized internal TCP service
- No OS route changes
- No TUN interface
- No root/admin privileges
- Clean shutdown

### Phase 3 — Multi-Session

Implement two concurrent VPN sessions with separate userspace network stacks.

Verify:

- Independent session lifecycle
- Overlapping CIDR ranges
- Session-specific destination selection
- No packet leakage between sessions
- Correct cleanup
- Concurrent TCP streams

### Phase 4 — OpenVPN

Research whether a maintained Rust-native or FFI implementation can expose packet I/O without TUN.

Compare options, native dependencies, licensing, platform support, and security maturity.

Support a minimal verified configuration first.

Do not claim full `.ovpn` compatibility prematurely.

### Phase 5 — IPsec / IKEv2

Investigate:

- IKE_SA_INIT
- IKE_AUTH
- CHILD_SA
- ESP packet processing
- NAT-T
- Dead Peer Detection
- Rekey and session renewal
- Authentication and certificates
- Fortinet-specific interoperability

Reuse mature implementations wherever possible.

### Phase 6 — Fortinet Compatibility

Separate standard IPsec/IKEv2 functionality from vendor-specific behavior.

Investigate:

- Fortinet IPsec
- Fortinet SSL VPN legacy support
- PPP-over-TLS
- Authentication challenges
- SAML/SSO integration
- MFA
- Session configuration
- Compatibility differences across FortiOS versions

Maintain an explicit verified compatibility matrix.

### Phase 7 — Hardening and Distribution

- Windows/macOS/Linux verification
- Interoperability testing
- Benchmarks
- DNS and packet leak testing
- Memory profiling
- Fuzz testing
- Dependency security review
- Stable CLI commands
- Public documentation
- Versioned releases

## 10. CLI Design

Build a thin CLI using the library.

Desired command structure:

```bash
vpn-client --help

vpn-client profiles list

vpn-client connect --profile company

vpn-client status

vpn-client disconnect --profile company
```

Application-scoped TCP proxy:

```bash
vpn-client proxy \
  --profile company \
  --listen 127.0.0.1:15432 \
  --remote 10.10.0.5:5432
```

This is a target CLI, not a claim that commands already exist.

The proxy must bind to loopback by default and must not expose the remote service to the LAN.

Add explicit authentication and safety controls before supporting non-loopback listeners.

Configuration should be extensible, with clear separation between public metadata and credentials.

## 11. Testing Strategy

Use layered testing:

1. Unit tests for configuration, state machines, and errors.
2. Packet-level tests using deterministic fixtures.
3. Mock VPN engines for session lifecycle.
4. Userspace netstack integration tests.
5. Local Docker/network test environments.
6. Real WireGuard interoperability tests.
7. Protocol-specific interoperability tests.
8. Multi-session tests with overlapping networks.
9. Failure-injection and cancellation tests.
10. Cross-platform CI.

Never mark an integration test as passing unless it actually ran.

Tests requiring external VPN servers should be clearly separated from offline tests.

Do not rely on enterprise production VPN infrastructure for automated testing.

## 12. Engineering Standards

Use:

- Stable Rust toolchain
- Tokio
- rustfmt
- Clippy
- rustdoc
- thiserror or equivalent typed errors
- tracing
- cargo-nextest when useful
- cargo-deny
- Dependabot or equivalent dependency monitoring
- GitHub Actions for cross-platform builds

Evaluate dependencies before selecting versions.

Do not invent crate APIs or pin nonexistent releases.

Use Cargo feature flags for optional VPN protocols.

Maintain a permissive-license goal of MIT OR Apache-2.0, subject to actual dependency compatibility and provenance review.

Add security and architecture documentation early.

Do not include unrelated UI, cloud services, account systems, telemetry, or monetization.

## 13. Initial Execution Instructions

You are working in a new project.

Proceed autonomously using reasonable technical defaults.

Do not start by implementing all protocols.

**For this initialization task, execute only Phase 0, Phase 1, and the smallest feasible Phase 2 vertical slice.**

Work in this order:

1. Inspect the environment, Rust toolchain, and repository.
2. Research Omnitun and candidate dependencies.
3. Write a short architecture and feasibility assessment.
4. Select initial dependencies with justified choices.
5. Create the Cargo workspace.
6. Implement the minimum viable core abstractions.
7. Implement a mock network engine and tests.
8. Integrate a real userspace WireGuard proof-of-concept if feasible.
9. Provide a TCP connectivity example.
10. Run formatting, compilation, linting, and relevant tests.
11. Document verified behavior, incomplete features, and blockers.
12. Create actionable milestones for subsequent protocols.

Do not fill the repository with placeholder implementations falsely marked complete.

Do not build a complex plugin system before the first real protocol works.

Prefer one working vertical slice over an impressive but nonfunctional architecture.

If a dependency cannot meet userspace isolation requirements, document the limitation and propose alternatives.

If live VPN connectivity cannot be verified without a test server, complete the offline implementation and clearly report the missing verification.

## 14. Required Deliverables

Produce:

- An initialized Rust workspace
- A compilable public library crate
- A CLI scaffold
- One real or explicitly blocked WireGuard userspace integration
- A mock VPN engine with tests
- An architecture document
- A protocol support matrix
- A security model
- An initial roadmap
- An Omnitun research report
- A dependency/license review
- A short final engineering report

The final report must contain:

- What was implemented
- What was tested
- What is still experimental
- What is not yet supported
- Any security concerns
- Recommended next milestone

## 15. Definition of Success

The long-term product vision is:

> vpn-client-rs is a reusable, cross-platform, multi-protocol VPN networking library that allows Rust applications to establish isolated VPN sessions and open TCP/UDP connections through them without modifying the host network configuration.

The first major technical milestone is much narrower:

> A Rust application can open a TCP connection to a private service through an in-process WireGuard tunnel, while ordinary system networking remains unchanged.

Once that works, expand the protocol engine architecture toward OpenVPN, IKEv2/IPsec, and Fortinet compatibility.

**Start now with research, architecture decisions, and repository initialization. Do not assume features are implemented until verified by code and tests.**
