# Desktop live interop (macOS / Windows) — implementation report

Date: 2026-12-10. Branch `feat/m6-desktop-interop`, PR [#16](https://github.com/hao159/vpn-client-rs/pull/16) (open, not merged).

## Result

| Check | Run | Outcome |
| --- | --- | --- |
| `interop-desktop.yml`, netstack peer, macos-26 + windows-2025 | [48540613579](https://github.com/hao159/vpn-client-rs/actions/runs/48540613579) | green: 4/4 tests (`live_echo`, `live_dropped_packets_low`, `live_stalled_reader`, `live_single_peer_udp_dns`), `peer reports HANDSHAKE ok` on both |
| Negative control (unrelated peer public key) | [48540628732](https://github.com/hao159/vpn-client-rs/actions/runs/48540628732) | fails as required on both OSes: datagrams reached the peer, 4/4 tests failed with `Timeout { operation: "connect" }`, the check step failed with "no handshake status file" |
| Native-peer spike | [48540628732](https://github.com/hao159/vpn-client-rs/actions/runs/48540628732) | `live_echo` passed on both OSes on attempt 3 (see below) |
| `ci.yml` | [48540613603](https://github.com/hao159/vpn-client-rs/actions/runs/48540613603) | green (fmt, clippy, tests, deny, leak-audit on all OSes) |

`workflow_dispatch` only works once the workflow is on the default branch. The negative
control and the spike therefore ran on a throwaway branch (`scratch/desktop-interop-controls`,
now deleted). That branch changed the workflow in only three ways: a `push` trigger for
itself, `NEGATIVE_CONTROL: 'true'`, and the spike `if:` removed. After the merge, run
`gh workflow run interop-desktop.yml -f negative_control=true` once to exercise the dispatch
input itself.

## Runner findings (fixed)

1. **The Windows temp-dir ACL is not acceptable for a profile directory.** `D:\a\_temp` lets
   BUILTIN\Users (S-1-5-32-545) create entries (mask 0x4), and the client's DACL check
   rightly refuses it. The plan's assumption that the inherited ACL is fine does not hold
   for directories. Fix: the peer creates the profile directory fresh, with a protected
   DACL for the user, SYSTEM and Administrators. On unix it uses mode 0700.
2. **pwsh `Start-Process` on unix pipes redirected output.** When the step's pwsh exits, the
   peer's next log write killed it with SIGPIPE. I reproduced this locally. Fix: on unix,
   start the peer through `bash`/`nohup` with direct file redirection.
3. **On windows-2025, a peer started in its own step was gone in the next step**, with no
   log line. The stop step now reports `the peer had already exited` on both OSes. Fix:
   start the peer and run the tests in one step. The handshake check and the stop remain
   separate `always()` steps, and the status file survives the kill, as the plan intended.

## Native-peer spike (non-blocking, dispatch only)

At most three failed attempts per OS were allowed.

- macOS: attempts 1 and 2 failed because binding port 7 on 10.99.0.1 needs root on macOS.
  Attempt 2 reran the unfixed code. `wg-quick up` itself worked both times (utun4). Attempt 3
  passed: brew `wireguard-tools` 1.0.20260223 with `wireguard-go` 0.0.20250522, `live_echo`
  ok, and `wg show` reported a latest handshake.
- Windows: attempt 1 failed on the profile ACL (a harness bug). In attempt 2 the WireGuard
  handshake with the tunnel service succeeded, but the echo server, started in an earlier
  step, was gone (finding 3). Attempt 3 passed: WireGuard for Windows 1.1.1 (choco),
  `/installtunnelservice`, `live_echo` ok, and the handshake timestamp was present.
- Conclusion: a native peer is feasible on both hosted runners. It covers TCP echo only and
  needs sudo/admin and a network install, so it stays non-blocking.

## Pinned versions

- Go toolchain `go1.27.5` (`go 1.27`, `toolchain go1.27.5` in go.mod), via `actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5` (v7.1.0) with `go-version-file`
- `golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee` (master, 2026-10-24), `gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c`, `golang.org/x/net v0.39.0`, `golang.org/x/sys v0.32.0`
- `actions/checkout@3d3c42e5…` (v7.0.1) and `dtolnay/rust-toolchain@39008827…` with Rust 1.100.1, the same as `ci.yml`

## Files

- `scripts/interop/netstack-peer/{main.go,private_dir_unix.go,private_dir_windows.go,go.mod,go.sum}`. The two `private_dir_*` files are OS-specific helpers inside the fixture directory.
- `.github/workflows/interop-desktop.yml`
- `crates/vpn-client/tests/live_wireguard.rs`: `live_single_peer_udp_dns`. Its targets can be overridden with `VPNRS_LIVE_UDP_ECHO`, `VPNRS_LIVE_DNS_NAME` and `VPNRS_LIVE_DNS_ADDR`.
- `docs/PROTOCOL_MATRIX.md` line 36 and the README status line. Lines 57 and 76 are unchanged.

## Open items

- Run `live_single_peer_udp_dns` against the lab VM peer in phase 5. Its UDP echo is on `:7007`, so it needs `VPNRS_LIVE_UDP_ECHO=10.99.0.1:7007` plus a DNS name and address the M1 DNS peer serves.
- The flakiness rule (more than 2 of 20 `main` failures) can only be judged after the merge.
- An existing flaky test, outside this change: in `ci.yml` run 48543166858 (a docs-only commit), `vpn-ipsec` `driver::tests::forged_and_unexpected_gateway_messages_do_not_end_the_tunnel` failed once on macos-latest. The 1 s `recv_ike` timeout at `crates/vpn-ipsec/src/driver/tests.rs:534` returned `None`. A rerun of the failed job passed.
