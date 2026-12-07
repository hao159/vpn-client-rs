# ADR 0002: WireGuard via boringtun

## Status

Accepted, 2026-12-07

## Context

The WireGuard engine must use an existing, maintained implementation of the Noise handshake and transport crypto; custom cryptography is out of scope. The engine runs in userspace without a tun device, so the implementation must be usable without its own device or socket handling. Candidates checked on crates.io on 2026-12-07: boringtun 0.7.1 (BSD-3-Clause, updated 2026-05-01), defguard_boringtun 0.7.2 (BSD-3-Clause fork, 2026-11-17), gotatun 0.10.3 (MPL-2.0, 2026-11-09), tokio-wireguard 0.1.3 (MIT OR Apache-2.0, last release 2024-08-04). Omnitun uses boringtun 0.7 with `default-features = false` (`docs/research/omnitun.md`).

## Decision

- Use boringtun 0.7.1 with `default-features = false`, through its sans-IO `noise::Tunn` API. The engine owns the UDP socket and the timer tick; boringtun only transforms buffers.
- Key types come from the `boringtun::x25519` re-export, so they match boringtun's own x25519-dalek; no direct x25519-dalek dependency.
- No boringtun or x25519 types appear in public signatures of any crate. Public configuration uses our own key wrappers, so the engine can be swapped without an API break.
- Switch trigger: if a RUSTSEC advisory against boringtun stays unfixed for 30 days, or a fix lands only in a fork, move to defguard_boringtun (a near drop-in fork).

## Consequences

- boringtun reads its own clock, so rekey and expiry timing cannot be faked with `tokio::time::pause()`; timer behaviour is verified with real-time tests against a live peer.
- boringtun pulls `ring` (a C build), so every build host needs a C compiler.
- boringtun's release cadence is slow (0.7.1 in 2026-05); the switch trigger above bounds the exposure.
- RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend, via x25519-dalek 2.0.1) is ignored in `deny.toml` because the affected backend needs a nightly compiler and boringtun only uses x25519; it does not meet the switch trigger, and the ignore is removed once boringtun depends on curve25519-dalek >= 5.1.0.

## Alternatives considered

- gotatun: active, but MPL-2.0 is banned by the license policy (`docs/research/dependencies.md`) and its API differs from boringtun's.
- defguard_boringtun: maintained fork; kept as the fallback rather than the default because boringtun is the upstream used by Omnitun and onetun. Its 0.7.2 release depends on x25519-dalek ^3.0 (curve25519-dalek 5.x), so switching would also clear RUSTSEC-2026-0620, at the cost of a new key-type generation (crates.io, checked 2026-12-07).
- tokio-wireguard: no release since 2024-08; looks unmaintained.
- Implementing the Noise protocol ourselves: rejected; no custom cryptography.
