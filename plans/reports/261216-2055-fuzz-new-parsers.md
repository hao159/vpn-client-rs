# Fuzz targets for vpn-sstp, vpn-anyconnect, vpn-l2tp and vpn-ppp-eap

Date: 2026-12-16. Branch `test/fuzz-new-parsers` (commit `6fa7d5d`, pushed, no PR).

## Outcome

There are eight new cargo-fuzz targets. Each one replays its seeds and ran for 5 minutes with no crash, timeout or OOM. The fuzz crate now also builds `vpn-client-rs` with `sstp` and `anyconnect`, so `profile_toml` covers the SSTP profile seed (finding 6 of the TLS/PPP review).

## Mechanism

This follows the existing pattern:
- Each crate has a `testing` feature and `#[cfg(any(test, feature = "testing"))] #[doc(hidden)] pub mod testing` holding a `fuzz` submodule.
- That submodule has one `&[u8]` entry per target, `seeds()` and unit tests.
- `fuzz/extract_seeds.rs` writes the seeds, and `cargo fuzz cmin` minimizes them.

Crate changes outside the new `testing` modules:
- **vpn-sstp:** `pub(crate)` on `validate_response`, `LIMIT`, `ProtocolRejects` (and its fields), `Inbound`, `inbound`, `parse`, `options` and `check_ip`. No behaviour changes.
- **vpn-ppp-eap:** `testing = ["dep:rcgen"]` plus an `rcgen` dev-dependency, as in vpn-fortissl. Its throwaway CA and client/server leaves are generated once per process.
- **vpn-l2tp:** `testing = ["vpn-ppp-eap?/testing"]` plus a `vpn-ppp-eap` dev-dependency with `testing`. `l2tp_ppp` is gated on `eap-tls`.
- **vpn-anyconnect:** `testing = []`. Nothing else changed.
- The root `Cargo.lock` gains one line: `rcgen` under `vpn-ppp-eap`.

## Targets

Runs are 5 minutes each on the pinned nightly-2026-12-01, single-threaded. "Seeds" is the count after cmin.

| Target | Parser covered | Seeds | Execs (5 min) | cov / ft | Result |
|---|---|---|---|---|---|
| `sstp_frames` | `packet_len` framing, `Call::receive`, `link::inbound` (LCP echo, CCP/IPv6CP reject, MRU truncation). A mode byte selects bind, disconnect and minimum MRU. **Oracle:** an accepted data frame re-encodes through `send_ppp` to the received bytes, with the reserved header bits cleared. | 5 | 3,802,721 | 451 / 1557 | clean |
| `sstp_http_response` | `https::validate_response` | 6 | 18,092,895 | 336 / 1108 | clean |
| `sstp_ppp_control` | `link::parse` and `options` (LCP/IPCP), `check_ip` in both directions | 5 | 47,398,773 | 69 / 111 | clean |
| `anyconnect_stream` | `Cstp::receive` data phase, IPv4 or dual stack, with fuzzer-chosen read size after a fixed CONNECT head. **Oracles:** `Ok(None)` consumed all input; data, probe, reply and keepalive records re-encode byte-exactly. | 5 | 1,337,857 | 631 / 1424 | clean |
| `anyconnect_connect` | `metadata::parse` through `Cstp::receive` in both modes, then `policy::tunnel` with the broadest valid allow list, then `policy::allowed6` on the trailing bytes. **Oracle:** every route lies inside the allow list and the includes, overlaps no exclude, and the route count is at most 256. | 7 | 645,119 | 2020 / 6919 | clean |
| `l2tp_datagram` | `ProtectedCall::receive` control/data dispatch: `Control::parse`/`message` (AVPs), `Call::receive_control`, `decode_ppp`/`wire::payload`. Also standalone `Control::parse` on each datagram. A mode byte adds `stop_before_ppp`, `request_stop` and `retransmit`. | 8 | 5,973,588 | 599 / 2666 | clean |
| `l2tp_ppp` | `PppSetup::receive` (LCP options, echo, the EAP-TLS gate) on a call driven to PPP, plus `Ipcp::receive` on the same frames | 3 | 162,636 | 2345 / 3454 | clean |
| `ppp_eap_tls` | `vpn_ppp_eap::Peer::step`: identity, start, L/M fragment reassembly, the 64 KiB cap, empty ACKs, and records fed to rustls | 6 | 317,970 | 2772 / 3597 | clean |
| `profile_toml` (existing, now with `sstp`/`anyconnect`) | `Profile` parsing, including the SSTP section | 11 (+1 SSTP seed) | 2,441,325 | 8115 / 22139 | clean |

No round-trip oracle was added where the encoding is not canonical:
- L2TP control: the encoder writes only LAC messages, and the decoder drops optional AVPs.
- L2TP data: the S/O/P fields are skipped.
- CSTP Disconnect: the body is discarded.

## Verification

All passed:
- `cargo +nightly-2026-12-01 fuzz build`.
- Seed replay with `-runs=0` for all 34 targets.
- `cargo fmt --all --check`.
- `cargo clippy --workspace --all-features --all-targets -- -D warnings`.
- `cargo test --workspace --all-features`, and the four crates with no features.
- `RUSTDOCFLAGS=-D warnings cargo doc` for the four crates.
- `cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories sources`.
- The committed corpus totals 964 KiB, under the 1 MiB cap.

## Crashes

None. `fuzz/artifacts` is empty.

## Review suggestions not covered

- **ESP transport-mode `open` (`vpn-ipsec` `esp::transport::Transport::open`).** This is reachable with fixed keys: a seal-first mode via `seal_as(TransportUdp)`, then a UDP length, port and checksum check. But it lives in `vpn-ipsec`, which is outside this task's file ownership and may be under edit for review finding 1. Suggested follow-up: extend `esp_open`'s mode byte, or add `esp_transport_open`, in `vpn-ipsec/src/testing/fuzz.rs` behind `l2tp-transport`.
- **`PointToPoint::receive` (`l2tp_ipv4`).** This is also in `vpn-ipsec`, behind `l2tp-lab`. It needs a live ESP SA plus a negotiated PPP link, and the review marks it low priority (its input is already ESP-authenticated). Skipped.
- **`l2tp_child_policy`.** This needs a new `testing`-only `FinalAnswer` constructor in `vpn-ipsec`. Skipped for the same ownership reason.
- **SSTP `Channel::lcp` / `Channel::ipcp` loops.** These are async methods on a `Channel` that owns a `BufReader<TlsStream<S>>`. They cannot be driven without TLS or a refactor, which would be a code change rather than a visibility change. `sstp_frames` and `sstp_ppp_control` cover the parsers those loops call (`inbound`, `parse`, `options`), but not the Nak/Reject/DNS-slot decisions inline in the loops.
- **IPCP behind `PppSetup`, and the TLS handshake beyond the ServerHello.** These need a completed mutual TLS handshake. The fuzzer cannot forge the server's encrypted flight, and rustls draws its own client random. `Ipcp` is fuzzed directly in `l2tp_ppp` instead. A replayed seed server flight stops at the ServerHello session-id echo.
- **No `anyconnect_profile` seed for `load_anyconnect`.** It belongs in `vpn-client/src/testing/fuzz.rs`, which this task does not own. The `anyconnect` feature is now enabled, so the seed can be added there.

## Notes

- **Reproducibility.** `ppp_eap_tls` and `l2tp_ppp` build a fresh rustls client per input with its own randomness. An input that fails deep inside TLS may need a few runs to reproduce. Every other target is deterministic.
- **Docs left alone.** SECURITY_MODEL and CONTRIBUTING were not updated: the docs are outside this task's ownership, and the review's finding 3 covers adding SSTP/CSTP rows. Those rows can now name these targets.
- **Pre-existing fmt drift.** `cargo fmt` reports a diff in the existing `fuzz/fuzz_targets/fortissl_http_response.rs`. CI does not format the fuzz crate, and I left it as is.

## Unresolved questions

- Should the `vpn-ipsec` targets (ESP transport open, `l2tp_child_policy`) go to a follow-up owned by whoever holds `vpn-ipsec` right now?

Status: DONE_WITH_CONCERNS
Summary: Eight new fuzz targets cover the SSTP, CSTP, L2TP and EAP-TLS parsers, with sound round-trip and policy oracles. All seeds replay and every target ran 5 minutes clean. profile_toml now compiles in SSTP and AnyConnect.
Concerns/Blockers: The vpn-ipsec suggestions (ESP transport open, PointToPoint, child policy) and the SSTP LCP/IPCP loop decisions are not covered. The first are outside file ownership; the loops need TLS or a refactor.
