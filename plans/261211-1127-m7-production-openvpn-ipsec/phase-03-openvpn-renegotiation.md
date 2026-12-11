---
phase: 3
title: "OpenVPN renegotiation"
status: completed
priority: P1
effort: "16h"
dependencies: [2]
---

# Phase 3: OpenVPN renegotiation

## Goal

An OpenVPN session survives renegotiations started by the server or by the client, so it outlives the server's `reneg-sec`.

## Context

- Single key slot today: `key_id` is fixed to 0 (`crates/vpn-openvpn/src/reliable.rs:78`). Inbound control packets with `key_id != 0` are malformed (`control.rs:273, 302`), and data packets with `key_id != 0` are dropped (`data.rs:152`). An inbound `SOFT_RESET_V1` ends the tunnel (`control.rs:290-294`). Packet-id exhaustion is an error (`data.rs:118-122`).
- Protocol facts, from [research](../reports/researcher-261211-0236-openvpn-production.md) §1:
  - Defaults: `reneg-sec` 3600, `hand-window` 60, `tran-window` 3600 (`options.c:877-881`). Jitter applies only on the server.
  - Renegotiation flow: a new key slot with the next key id (1..7, wrapping 7→1), a fresh reliability layer whose message ids restart at 0, and a fresh rustls `ClientConnection`. Session ids stay the same. Key method 2 runs again without `PUSH_REQUEST`, and the new EKM comes from the new TLS session.
  - Send-key switch: keep sending on the old key until `min(hand-window, reneg-sec/2)` after the renegotiation starts, or until the first authenticated packet arrives on the new key (`ssl.c:4112-4134`).
- User decision: on failure, the old key keeps working until it expires (`tran-window`), then the tunnel ends with `TunnelLost` and the session rebinds through phase 2.

## Files

- Modify: `crates/vpn-openvpn/src/control.rs`: a `KeySlot` (key id, reliability, TLS connection, state) with at most three slots (current, lame duck, renegotiating), and a renegotiation state machine for both initiators. Split it into a `control/rekey.rs` submodule if `control.rs` would pass ~600 lines.
- Modify: `crates/vpn-openvpn/src/reliable.rs` (key id per instance), `wire.rs` (send `SOFT_RESET_V1`), `data.rs` (keys indexed by key id, old key accepted inbound until it expires, packet-id trigger at `0xFF000000`), `driver.rs` (a client `reneg-sec` timer measured from each key slot's establishment, not from session start; the `hand-window` deadline; lame-duck expiry), `config.rs` (`reneg_sec: Duration`, default 3600 s, `0` disables; doc-commented) <!-- Red Team: timer per slot -->
- Modify: `crates/vpn-openvpn/src/control/tests.rs`, `engine/tests.rs`, `testing/fixtures.rs`
- Modify: `crates/vpn-openvpn/src/testing/fuzz.rs` and `fuzz/fuzz_targets/openvpn_control.rs`: drive the harness through a renegotiation, so non-zero key ids are reached
- Modify: `docs/PROTOCOL_MATRIX.md` (renegotiation row), `CHANGELOG.md`

## Steps

1. Generalise the reliability and TLS state into `KeySlot`. Key id 0 is the first slot, and the existing tests must pass unchanged before any new behaviour lands.
2. Server-initiated renegotiation. On `SOFT_RESET_V1` with the next key id, open a new slot, answer with `SOFT_RESET_V1`, run TLS and key method 2 (the same certificate; the username and token come in phase 5), and derive the new data keys. A soft reset with an unexpected key id is dropped, not fatal. A peer `SOFT_RESET_V1` for the key id the client is already negotiating merges into that slot, as `ssl.c` does, so a simultaneous start by both sides yields one new key. <!-- Red Team: collision rule -->
3. Client-initiated renegotiation when `reneg_sec` elapses or the outbound packet id reaches `0xFF000000`.
4. Data path: send on the old key until the switch rule fires, then on the new one. Accept inbound on both until `tran-window` ends, each slot with its own replay window. Then drop the lame duck and zeroize its keys.
5. Failure: if the new slot is not ready within `hand-window`, discard it, keep the current key, and retry at the next trigger. When the current key's `tran-window` expires with no successor, end with `TunnelLost`, which phase 2 turns into a rebind.
6. Offline tests through the scripted server in `testing/fixtures.rs`:
   - server-started and client-started renegotiation;
   - eight renegotiations in a row, covering the 7→1 wrap;
   - packets on the old key still accepted inside the window and dropped after it;
   - a failed renegotiation keeping the tunnel up until the old key expires;
   - a replayed `SOFT_RESET_V1` being ignored;
   - both sides starting a renegotiation within one round trip, ending with one new key;
   - the client timer restarting after a server-started renegotiation, so it does not fire a second one minutes later;
   - a failed renegotiation followed by key expiry producing `TunnelLost`, which a `TunnelSession` turns into a rebind (phase 2);
   - packet-id exhaustion triggering a renegotiation.

## Verification

- `ak host gate -- cargo test -p vpn-openvpn`
- `ak host gate -- cargo clippy --workspace --all-targets --all-features -- -D warnings`
- Seed replay of the fuzz targets passes (`fuzz.yml` PR job).
- The live check is in phase 11 (`reneg` variant).

## Risk

- Send-key timing differs from the server, which drops packets around the switch. Signal: loss counters rise only at renegotiation in the phase 11 run. Response: match `ssl.c:4112-4134` exactly. The research marks this as unconfirmed until the lab run.
- The server may need the client to renegotiate before `tran-window` for its own keys. Phase 11 covers this with a run where the client never starts a renegotiation.
