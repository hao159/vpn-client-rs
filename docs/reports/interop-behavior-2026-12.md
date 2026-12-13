# VPN behavior verification · 2026-12-13

This is a **partial** matrix run. All sessions used disposable fixtures on one Linux
x86_64 machine. No user's VM, private accounts, deployed VPN, or FortiGate was
used. Unless the independent peer is named, a success is local protocol behavior,
not a vendor interoperability claim.

## Workspace

| Revision | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| Baseline `f3152e6` | 894 | 21 | 39 |
| Before disconnect fix, `abec2d0` | 899 | 22 | 41 |
| After disconnect fix, `fbb924a` | 901 | 21 | 41 |

Counts include workspace doctests. Ignored tests are **not** counted as passes;
the separate WireGuard runs below do not change these totals. All three
workspace commands returned a nonzero exit code. The final 21 failing test
names match the baseline exactly: 7 in `vpn-cli --test cli_daemon`, 14 in
`vpn-cli --test daemon`. This environment denied Unix-domain socket binding
(`EPERM`) and daemons could not start. These tests still need a normal Unix
runner; no skip or altered assertion was added. Formatting, Clippy and rustdoc
passed, as did building the library with OpenVPN as its only protocol.

Reproduce from the repository root with cached dependencies (Rust 1.100.1):

```sh
cargo fmt --all --check
cargo clippy --workspace --offline --locked --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --offline --locked --all-features --no-deps
cargo build --locked --offline -p vpn-client-rs --no-default-features --features openvpn
cargo test --offline --workspace --all-features --locked --no-fail-fast
cargo test --offline --locked --all-features -p vpn-cli --test cli_daemon --test daemon
```

## WireGuard: independent peer on Linux loopback

The [Go peer](../../scripts/interop/netstack-peer/go.mod) uses wireguard-go
`b3bc704ef0ee` rather than the client's crypto engine. Go 1.27.5, Bash, Python
3.12, a Rust build toolchain and a free UDP port 51820 on localhost suffice;
first use also needs the pinned dependencies. Run one case at a time. These
[commands](../../scripts/interop/run-loopback.sh) generate ephemeral profiles,
start only local processes and require neither Docker nor a TUN device.

| Command | Result and boundaries |
| --- | --- |
| `scripts/interop/run-loopback.sh library` | **PASS**. The five tests passed twice, 168.29 s and 167.94 s (first direct run of the same test set, then the wrapper). The runner checks the five named results, count and independent handshake marker. |
| `scripts/interop/run-loopback.sh foreground` | **PASS** twice. While the disposable peer was paused, the stale relay closed after 95.1 s and 95.2 s. After resume, a new peer handshake and IPv6 echo on the **original** CLI listener succeeded without restarting the proxy. |
| `scripts/interop/run-loopback.sh daemon` | **FAILED at setup**: daemon control endpoint unavailable. Recovery assertions **NOT RUN**. On a compatible host this must preserve the session ID across reconnect, deliver a new echo, then remove the session on disconnect. |

The [library tests](../../crates/vpn-client/tests/live_wireguard.rs) cover
`live_echo`, `live_dropped_packets_low` (20 MiB), `live_single_peer_udp_dns`,
`live_stalled_reader` (4 MiB on a stalled stream while another makes 30 round
trips), and `live_dual_stack`. The latter carries simultaneous IPv4 and IPv6
TCP, same-port dual-family UDP including a 1,232-byte IPv6 payload, and A and
AAAA lookups through an IPv6-only resolver. The **outer** endpoint is IPv4
loopback. No outer IPv6, Internet path, NAT, physical MTU, or cross-platform
claim follows. The peer and test changes are in `40275cb`; the
[CLI recovery harness](../../scripts/interop/wg-cli-rebind.py) is in `3d4d723`.

## OpenVPN and IKEv2

- [Password-only OpenVPN](openvpn-password-only.md): local scripted session,
  rekey using an issued token and real CLI import passed. **NOT RUN** against
  stock OpenVPN 2.6. See that report for `auth-only` and `cli-auth-only`.
- [Client-requested UDP encapsulation](interop-ipsec-client-natt.md): an
  authenticated scripted IKEv2 peer checked the initial NAT-D payloads and
  both retries. **NOT RUN** against a neutral strongSwan gateway. The report
  specifies a separate isolated native Linux Docker runner and control case.

This host had neither Docker nor `/dev/net/tun`. Previous
[M7 results](interop-openvpn-ipsec-m7-2026-12.md) do not prove these new rows.

## Fortinet

The [consumer tests](../../crates/vpn-client/tests/fortissl_offline.rs)
exercise the caller-owned event channel during login, the browser callback
followed by PPP/UDP, cancellation, a denied push and normal TCP disconnect.
An initial workspace run exposed an intermittent missing LCP Terminate on
clean disconnect. A paused-clock test reproduced it reliably: a buffered
packet needed a reply but cancellation won **before the first write poll**.
The driver now terminates the clean link and still avoids any further frame
after an interrupted write. The new regression failed before the fix (0
terminations, expected 1). Afterwards 110 engine unit tests passed and all six
consumer tests passed in each of 20 consecutive runs.

```sh
cargo test --offline --locked -p vpn-fortissl --lib --all-features
for i in $(seq 1 20); do
  cargo test --offline --locked --all-features -p vpn-client-rs --test fortissl_offline || exit 1
done
```

FortiGate IPsec and SSL tunnel mode: **NOT RUN**. The full-encryption evaluation
licence and an approved isolated compatible appliance are prerequisites.
[Phase 8](../../plans/261208-1742-m4-fortinet/phase-08-live-interop-and-docs.md)
is a test specification, **not** an installed runner. Neither a prerecorded
capture nor a browser fixture proves FortiGate support.

## Remaining checks

- On a Linux runner which permits tracing its own processes, run
  `scripts/leak/audit.sh --scenarios` and `scripts/leak/audit.sh --self-check`.
  **NOT RUN** here: even a tracing preflight failed with `PTRACE_TRACEME`
  denied. [Older audit results](leak-audit-0.1.0.md) are historical only.
- macOS and Windows on this revision: **NOT RUN**. Run the workspace command
  above and the [desktop workflow](../../.github/workflows/interop-desktop.yml)
  on each supported runner. Native-device behavior and stock OpenVPN/IPsec
  loopback coverage remain separate work.
- This is not a fuzz campaign, human security review, release approval, tag or
  publication. [M4 and M5 gates](../ROADMAP.md) remain open.

## Reproduce a full WireGuard peer process restart

On a disposable unprivileged Linux runner, with the prerequisites for the
existing loopback exercises, run:

```sh
scripts/interop/run-loopback.sh daemon-restart
scripts/interop/run-loopback.sh foreground-restart
```

This is a separate check from `daemon` and `foreground` (pause/resume).
The first wireguard-go process must exit cleanly. The test waits for the
old relay to close and, in daemon mode, verifies it retains its session ID
while reconnecting. The replacement is a **new process**, using the same
two disposable static identities via an anonymous pipe, not transferred
handshake or session state. The CLI continues to use its original private
profile. Require a fresh peer handshake marker and an exact echo through
the unchanged listener, then disconnect and stop the daemon. This checks
recovery, **not** preservation of old TCP streams or kernel driver state.
The [isolated workflow](../../.github/workflows/interop-wg-daemon.yml)
runs the four cases on separate Ubuntu runners without a VM.
