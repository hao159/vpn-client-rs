# Fix: TLS record recovery, explicit crypto provider, CSTP cookie replay and liveness

Date: 2026-12-16. Branch `fix/tls-record-recovery` (from origin/main 657adf3), pushed. No PR opened.

## Outcome

All four requested items are implemented and tested:

1. A TLS record error on an established managed SSTP, CSTP or FortiSSL tunnel now loses the tunnel (`TunnelLost`), so the session reconnects instead of ending `Failed`.
2. SSTP and the EAP-TLS peer use the ring provider explicitly. No library code installs or reads the process-wide default.
3. CSTP fresh-cookie recovery refuses any cookie the session already used. It uses a per-session keyed-HMAC history with a 64-cookie budget, mirroring FortiSSL.
4. CSTP probes after at most 60 s of silence: `min(server DPD, 60 s)`, and 60 s when the gateway sends no DPD or sends 0.

Each new managed-session test was checked against the old code by reverting just the fix: the FortiSSL, CSTP, SSTP and crypto-provider tests all fail without it.

## Classification rule (item 1)

Each engine inspects the inner `rustls::Error` through `io::Error::get_ref()` and a downcast. It never matches on message text. On an established stream:

- `AlertReceived`, `InvalidCertificate` and `NoCertificatesPresented` stay terminal (`Rejected`).
- Every other rustls error becomes lost transport. That covers `DecryptError` and `InvalidMessage`, and also errors such as an out-of-place plaintext record, which an on-path attacker can trigger just as easily.
- A non-rustls `InvalidData` stays terminal. One example is invalid SSTP framing inside the authenticated stream.
- Handshake-time behaviour is unchanged. SSTP negotiation and the FortiSSL strict `connect` still retry only on transport loss. CSTP's TLS handshake still maps everything other than transport loss to `TransportError::Tls`.

Where the rule applies, per engine:

- **SSTP:** `transport()` in `crates/vpn-sstp/src/link/engine.rs`. It covers only the driver loop after `connect` returned. An injected record during PPP/IPCP negotiation still fails that attempt as `Rejected`, which the decision treats as handshake time. The SSTP test therefore waits for tunnel traffic before injecting.
- **CSTP:** `io_error()` in `crates/vpn-anyconnect/src/transport.rs`. It covers every read and write after the TLS handshake, including the CONNECT exchange. An injected record during the CONNECT response is a retryable `TunnelLost` attempt failure, like a reset there. This is the same post-TLS-handshake threat, so I applied the rule consistently.
- **FortiSSL:** a new `tls::is_unauthenticated_record()`, used by the driver's `io_error` next to `is_transport_loss`. `is_transport_loss` itself is unchanged, so the strict managed handshake still refuses everything except transport loss.

## Files changed

- `crates/vpn-sstp/src/link/engine.rs`: the record-aware `transport()` plus a unit test.
- `crates/vpn-sstp/src/https.rs`: an explicit ring provider, with a `WebPkiServerVerifier` built from the same provider (TLS 1.3 and 1.2, unchanged).
- `crates/vpn-sstp/tests/crypto_provider.rs` (new, its own test binary): it builds `SstpConfig`, connects, and asserts `CryptoProvider::get_default().is_none()`.
- `crates/vpn-ppp-eap/src/lib.rs`: an explicit ring provider and verifier (still TLS 1.3 only).
- `crates/vpn-anyconnect/src/transport.rs`: the record-aware `io_error()`, updated `TransportError` docs, and a unit test.
- `crates/vpn-anyconnect/src/engine.rs`: the `Used` replay guard. It is boxed, because the HMAC key would otherwise trip `clippy::large_enum_variant` on `ConnectConfig`. Also the 60 s probe ceiling, updated `with_cookie_refresh` docs, and unit tests for replay and budget.
- `crates/vpn-anyconnect/Cargo.toml` and `Cargo.lock`: add `ring` (already a workspace dependency).
- `crates/vpn-anyconnect/tests/engine_liveness.rs` (new): with no DPD, `DPD: 0` and `DPD: 300`, the engine probes at 60 s, and an unanswered probe gives `TunnelLost` plus `ConnectionExpired`.
- `crates/vpn-anyconnect/README.md`: the managed-recovery paragraph now describes replay refusal, record recovery and the 60 s probe. The old "idle black hole may go unnoticed" caveat is removed.
- `crates/vpn-fortissl/src/tls.rs` and `driver.rs`: `is_unauthenticated_record`, updated doc comments, and a unit test.
- `crates/vpn-fortissl/src/testing/{gateway,peer}.rs`: a new `Gateway::corrupt_tls_record()`. It writes one undecryptable application-data record below TLS, through a duplicated socket handle, on a record boundary inside the peer task, and leaves the connection open.
- `crates/vpn-client/src/client.rs`: `connect_rebinding` and `connect_fortissl_rebinding` now say that an unauthenticated record counts as transport loss, and that alerts and certificate failures do not.
- `crates/vpn-client/tests/sstp.rs`: `managed_sstp_reconnects_after_an_injected_tls_record` and `managed_sstp_stops_when_the_reconnect_presents_an_untrusted_certificate`.
- `crates/vpn-client/tests/anyconnect_offline.rs`: `managed_cstp_reconnects_with_a_fresh_cookie_after_an_injected_tls_record` and `managed_cstp_stops_when_the_reconnect_presents_an_untrusted_certificate`.
- `crates/vpn-client/tests/fortissl_offline/recovery.rs`: `an_injected_tls_record_rebinds_with_a_fresh_cookie_instead_of_failing`. FortiSSL's certificate-stays-terminal case was already covered by `tls_cert_and_negotiated_routes_are_fenced_during_recovery`, which I reused rather than duplicated.

The library grep for `install_default`, `Config::builder()` and `builder_with_protocol_versions` under `crates/*/src` now finds only test code. That is `https.rs`'s `#[cfg(test)]` `ServerConfig::builder()`, which tests may keep. `vpn-anyconnect` already passed a provider, and its `with_root_certificates` takes the verifier algorithms from that builder's provider (rustls 0.23.48 `client/builder.rs:51-61`), so it needed no change.

## Verification

All heavy commands ran through `ak host gate`, one at a time.

| Command | Result |
|---|---|
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-features --all-targets -- -D warnings` | pass |
| `cargo test -p vpn-sstp` / `-p vpn-ppp-eap` / `-p vpn-anyconnect` / `-p vpn-fortissl`, each with `--all-features` and with `--no-default-features` | pass |
| `cargo test -p vpn-client-rs --no-default-features --features sstp,anyconnect,fortissl` | pass |
| `cargo test --workspace --all-features` | pass (60 test binaries, 0 failures) |

`cargo test -p vpn-client-rs --no-default-features` on its own does not compile. That is by design: the crate has a `compile_error!` that requires at least one protocol feature, and it predates this change.

## Proposed CHANGELOG "Fixed" bullets

- `vpn-sstp`, `vpn-anyconnect`, `vpn-fortissl`: one TLS record injected by an on-path attacker into an established rebinding session used to end it as `Failed`. A record that fails authentication, or that rustls otherwise refuses, on an established tunnel now loses the tunnel (`TunnelLost`), so a rebinding session reconnects. For CSTP and FortiSSL the reconnect asks the fresh-cookie provider for a new cookie. A TLS alert from the gateway, a certificate failure, and handshake-time failures other than transport loss still end the session.
- `vpn-sstp`, `vpn-ppp-eap`: the SSTP HTTPS client and the EAP-TLS peer now use the ring provider explicitly instead of the process-wide rustls default. Before, building an `SstpConfig` panicked in applications whose dependency graph also enables rustls's aws-lc-rs provider. Otherwise it silently installed ring as the host application's process default.
- `vpn-anyconnect`: managed CSTP recovery refuses a refreshed cookie that the session already used, before sending it, and stops after 64 cookies per session, as FortiSSL does. It keeps only keyed digests, never raw cookies. Before, a provider that returned its cached cookie replayed it on every reconnect.
- `vpn-anyconnect`: a CSTP session probes the gateway after at most 60 s of silence, even when the gateway negotiates a longer DPD interval or none (`X-CSTP-DPD` missing or 0). Before, an idle managed session on a black-holed path stayed `Connected` indefinitely.

## Unresolved questions

1. A corrupted record that arrives after the TLS handshake but before the tunnel is up stays terminal for SSTP (during PPP negotiation) and for FortiSSL (tunnel upgrade and PPP negotiation, per the existing managed mapping). For CSTP it is a retryable attempt failure (during CONNECT). This follows "handshake-time failures stay terminal" for SSTP and FortiSSL. Should the controller want post-TLS-handshake negotiation treated like the established tunnel in all three engines, that is a small follow-up.
2. `docs/SECURITY_MODEL.md` and the review-scope docs may want a line on the CSTP replay guard and the record-recovery rule. I did not touch `docs/`, as instructed.

Status: DONE
Summary: Managed SSTP, CSTP and FortiSSL now reconnect after an injected TLS record. Alerts, certificate failures and handshake failures stay terminal. SSTP and EAP-TLS use the ring provider explicitly. CSTP refuses reused cookies (64-cookie budget) and probes after at most 60 s of silence. Each change has tests, and fmt, clippy and the workspace tests pass.
Concerns/Blockers: none blocking; see the unresolved questions about post-handshake negotiation and docs.
