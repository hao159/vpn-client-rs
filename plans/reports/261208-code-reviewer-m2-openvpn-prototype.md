# Code review: M2 OpenVPN prototype (vpn-openvpn + core/client wiring + interop scripts)

Date: 2026-12-08. Reviewer: code-reviewer (read-only). Plan: `plans/261208-0741-m2-openvpn-feasibility/` (phase 03, 04). ADR: `docs/adr/0006-openvpn-rust-native.md`.

## Scope

- New: `crates/vpn-openvpn/**` (wire, reliable, tls, control, push, data, driver, engine, config, testing, tests), `scripts/interop/{run-m2.sh,m2-fixture.sh,m2-server.conf}`, `crates/vpn-client/tests/live_openvpn.rs`.
- Changed: `vpn-core` (`VpnError::Rejected`, terminal in `run_one_attempt`, `ProtocolKind::OpenVpn`), `vpn-client` (`openvpn` feature, façade, registry test).
- About 5.3k LOC in the new crate and scripts.
- Checks run: `cargo test -p vpn-openvpn` passes (76 passed, 2 live tests ignored). Scratch probe against rustls 0.23 (see M1).

User decisions taken as given and not questioned: rustls(ring) + ring, UDP only, TLS-EKM only, AES-256-GCM only, compression refused, no tls-auth/tls-crypt/renegotiation.

## Overall assessment

The security-critical parts hold up. The verifier, AEAD layout, replay commit order, push fail-closed rules and timer handling are correct, and I found no way to bypass server authentication or decrypt/inject data. One real defect affects robustness: session pinning accepts a server reset that acknowledges nothing. Combined with how TLS alerts are classified, this lets a blind (off-path) UDP spoofer turn the documented "DoS only" limit into a terminal `Rejected` that is never retried. Everything else is Low.

## Critical

None.

## High

None.

## Medium

### M1. Session pin accepts an unacknowledged `HARD_RESET_SERVER_V2`, so a blind spoofer can force a terminal `Rejected`

- Where: `crates/vpn-openvpn/src/control.rs:239-252` (pin branch), `control.rs:106-114` (`tls_error`).
- Line 239 only drops a packet when `ack_session_id` is `Some(other)`. A reset with **no** ACK array (`ack_session_id == None`) and **any** `message_id` passes, and lines 245-252 pin its session id. A stock 2.6 server always acknowledges our reset in its own: the lab probe records `ack_len 1, acknowledges our session id` (`plans/reports/261208-phase2-openvpn-lab-fixture.md:27`, check at `m2-fixture.sh:626-630`), and `testing.rs` piggybacks the ACK too. Requiring the ACK therefore costs nothing in compatibility.
- Failure scenario (blind attacker that can spoof the server's IP:port and guess or flood the client's ephemeral port during the first RTT):
  1. The forged reset `{opcode 8, sid X, ack_len 0, msg_id 0}` pins X. The real server's reset is then dropped as `foreign_session`.
  2. The forged `CONTROL_V1 {sid X, no acks, msg_id 1}` carries a plaintext TLS alert record `15 03 03 00 02 02 28`.
  3. rustls returns `AlertReceived(HandshakeFailure)`. **Verified** with a scratch rustls 0.23 client fed this record right after its ClientHello: the output was `Some(AlertReceived(HandshakeFailure))`.
  4. `tls_error` maps this to `VpnError::Rejected`. `session.rs:297` treats `Rejected` as terminal, so there is a single attempt and no retry, and the user sees "connection rejected: tls: received fatal alert".
  The same works with a forged TLS 1.2 ServerHello+Certificate (gives `InvalidCertificate`) or a ServerHello without EMS (gives `PeerIncompatible`). Neither needs anything the blind attacker cannot construct.
- Why this is not just the documented limit: ADR 0006:43 accepts DoS by on-path or spoofing attackers *because* "the client limits this to denial of service by pinning the session ids". With the pin as written, a blind attacker wins the pin. The result is also permanent rather than a retried transient DoS.
- Secondary effect: a pin reset with `message_id != Some(0)` (for example 5) is accepted. The skip at `control.rs:289` (`delivered == 1`) then discards the real message 0 instead of the reset.
- Fix (no product decision needed):
  ```rust
  None => {
      if p.opcode != HARD_RESET_SERVER_V2
          || p.key_id != 0
          || p.message_id != Some(0)
          || p.ack_session_id != Some(self.local_sid)
          || !p.acks.contains(&0)
      {
          self.drops.foreign_session += 1;
          return Ok(false);
      }
      ...
  }
  ```
  An off-path attacker would then have to guess the 64-bit `local_sid`. Add tests: a reset without an ACK is dropped and counted; a reset with `msg_id 5` is dropped; the existing `retransmitted_server_reset_is_reacknowledged` stays green (it already carries the ACK).

### M2. Pre-authentication TLS alerts and incompatibilities are classified as terminal `Rejected`

- Where: `crates/vpn-openvpn/src/control.rs:106-114`.
- `AlertReceived` and `PeerIncompatible` become `Rejected` regardless of handshake progress. Before the server has authenticated (TLS 1.3 before `CertificateVerify`/`Finished`, all of TLS 1.2 before `Finished`), these records are unauthenticated. After M1 is fixed, only an on-path attacker can forge them. That still converts the documented on-path DoS into a no-retry outcome. The plan (phase-04 line 31) lists "certificate rejected" as terminal, meaning *our verifier* rejected the cert. It does not list peer alerts, so this mapping goes beyond the plan.
- This touches the terminal-error policy, so I am presenting options rather than a fix:
  - (a) Keep it as is and document in ADR 0006 that an on-path attacker can force a non-retried `Rejected`.
  - (b) Map `AlertReceived`/`PeerIncompatible` to `Handshake` (retryable) while `tls.is_handshaking()` and no peer certificate has been verified. Keep `InvalidCertificate`/`NoCertificatesPresented` (our own verdict) as `Rejected`. Trade-off: a real server alert caused by a refused client cert (TLS 1.2 sends it in plaintext) gets retried up to the policy limit instead of failing fast.
  - (c) Option (b), but only for TLS 1.2-era plaintext alerts.

## Low

### L1. The plaintext cap is checked per batch, not per message
`control.rs:318`: `plaintext.len() + n > 2 * MAX_CONTROL_MESSAGE` is evaluated inside the `pop_in_order` loop, and the buffer is only drained afterwards in `process_messages` (`control.rs:312`). When a gap fills, up to `RECV_WINDOW` (8) messages of about 1100 B each can be delivered at once (about 8.8 KiB). That fails with "control message exceeds 4096 bytes" even if every NUL-terminated message is small. This is unlikely with a stock server, whose post-handshake control traffic is tiny. Fix: call `process_messages` after each `read_plaintext`, or drain inside the loop.

### L2. `redirect-gateway`, IPv6 options and IPv6 DNS are silently ignored or passed through
`push.rs:194` logs and ignores `redirect-gateway`/`route-ipv6`/`ifconfig-ipv6`. With a full-tunnel server, `routes` stays at the /24 subnet, so `outbound_allowed` (`driver.rs:212`) silently drops all internet-bound netstack traffic. This fails closed (no leak, since the netstack is the only path), but the cause is invisible. `push.rs:153-160` accepts an IPv6 `dhcp-option DNS` into `TunnelConfig.dns` although the engine advertises `ipv6: false`. Fix: translate `redirect-gateway [def1]` into `0.0.0.0/1` + `128.0.0.0/1` routes, or refuse with a typed error. Drop or warn on IPv6 DNS servers.

### L3. No dead-peer detection when the server pushes no `ping-restart`
`engine.rs:162-166` and `driver.rs:104-116`: without a pushed `ping-restart`, the tunnel never detects a vanished server. Stock `keepalive` pushes it, so this is low. Optionally add a client-side default (for example 120 s) or a config field.

### L4. `check_io` is copied verbatim from the WireGuard driver
`vpn-openvpn/src/driver.rs:32-50` duplicates `vpn-wireguard/src/driver.rs:34-56`. Any future change to the transient-error policy (for example adding ENOBUFS) must be made twice. Move it to `vpn-core`.

### L5. Test gaps
- No test for the inbound filter (source outside routes, destination != pushed address). Only the outbound "never encrypted" case is covered (`engine/tests.rs:186-191`).
- No test that an unacknowledged reset is refused (add with M1).

### L6. Raw verb-7 logs outlive `down` in the `kat` variant (informational)
`m2-fixture.sh:181,544` keep `kat-*-verb7.log` and the pcap in `target/interop-m2/<run>/` (git-ignored, 0600). `check_tree_for_keys` only scans `*.key` bodies. The material is throwaway lab material and this is intended, but `down` does not report these files.

## Verified correct (risk calibration)

- **tls.rs**: `verify_for_usage` uses only the configured anchors (`tls.rs:105-114`). `KeyUsage::required(serverAuth)` rejects a missing EKU, and a CA-flagged leaf is rejected (`CaUsedAsEndEntity`), all tested. The CN check accepts exactly one CN with exact bytes after chain validation. The handshake signatures for 1.2 and 1.3 are delegated to the provider algorithms, with negative tests in `control/tests.rs:63`. `require_ems`, resumption disabled and SNI disabled are in place. I found no bypass.
- **data.rs**: the header, peer-id, key-id and id≠0 checks run first. The replay `check` does not mutate state, and `commit` runs only after a successful `open_in_place_separate_tag` (`data.rs:199-212`). The nonce is `packet_id‖implicit_iv`, the AAD is the 8-byte header, and the tag comes before the ciphertext. Send fails with `TunnelLost` at `u32::MAX` before wrap. Shifts are bounded (`back < 64`).
- **driver.rs**: the pre-`select!` deadline check prevents starvation. All deadline sources move into the future after `timers` runs (`last_tx` is updated even on transient send errors, and reliable `resend_at = now + rto`), so there is no busy loop. Ping-restart is reset only by AEAD-verified data or by TLS plaintext (`handle_datagram` returns true only then). Filters match the plan. The exit notification is sent on both shutdown paths.
- **engine.rs**: the connect budget is `connect_timeout - 500 ms` and returns its own `Timeout`. Dropping the future drops the socket. `est.keys` is dropped right after `DataChannel::new`.
- **reliable.rs**: the receive window and map are bounded at 8. Duplicates are re-acked, the send window is 4, the RTO is capped at 4 s, `next_timeout` agrees with `poll_transmit`'s due test, and at most 4 ACKs are sent.
- **push.rs**: every plan fail-closed rule is present and tested. Errors never echo option values, and `auth-token` is never logged (tested).
- **control.rs**: the 4 KiB per-message cap, sanitization (printable ASCII, 128 bytes), and `SOFT_RESET` on the pinned session giving a typed `TunnelLost` are implemented. Foreign and out-of-window packets are dropped and counted. EKM is called with context `None` into a `Zeroizing` buffer.
- **Scripts**: create and delete only resources with the run label, refuse to start on conflicts, use `umask 077` for key copies, delete keys early, run the git-grep leak check before deletion, and preserve the failure status separately from teardown.

## Documented prototype limits (not findings)

Unauthenticated control channel (ADR 0006:43, but see M1), partial zeroization (ring key schedule and `implicit_iv` not zeroized, ADR 0006:45), no renegotiation (tunnel ends at `reneg-sec`), IPv4 only, no CRL/revocation checking (not listed in the ADR; worth adding to the production follow-ups next to tls-crypt).

## Recommended actions

1. M1: require the reset to be `message_id == 0` and to ACK our `local_sid`. Add tests.
2. M2: decide the classification policy for pre-authentication alerts (options a/b/c) and record the decision in ADR 0006.
3. L1/L2: per-message plaintext draining; handle or refuse `redirect-gateway`; filter IPv6 DNS.
4. L4/L5: hoist `check_io`; add inbound-filter tests.

## Metrics

- Tests: 76 passed in `vpn-openvpn` (2 live tests ignored); this reviewer did not re-run the workspace, clippy or deny (the requester reports them clean).
- Type coverage, test coverage: not measured.
- Lint: not re-run.

## Plan follow-ups (not edited)

The checklist items in phase 03 and phase 04 appear implemented, except the inbound-filter test (L5). The checkboxes in the phase files are still unticked. That is for the lead or planner to update.

## Unresolved questions

- M2 policy choice (a/b/c) needs the user.
- Should `redirect-gateway` be supported in the prototype, or refused explicitly?
