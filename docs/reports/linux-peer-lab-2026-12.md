# Linux peer lab • 2026-12-13

The [dedicated GitHub workflow](../../.github/workflows/linux-peer-lab.yml) runs only on pushes to `ci/linux-peer-lab` or `ci/night-lab-standard` in this repository. Each matrix member gets a fresh GitHub-hosted Ubuntu 24.04 runner; it never targets the developer's VM or another VPN. A test failure, unavailable fixture or failed teardown fails that job. The workflow does not publish ports, require user-provided secrets or upload artifacts. The lab is independent of normal CI, which leaves live cases ignored.

## Reproduction

Use **only** an isolated disposable native Linux runner under your control, as a non-root user with access to rootful Docker at `/var/run/docker.sock`, a TUN device, Bash, a C compiler, Rust 1.100.1, OpenSSL, Python 3, iproute2 and child-process `strace -yy`. Docker creates a temporary bridge on this runner. Do not use an application host. Leave `VPNRS_VM`, any VM options, `VPNRS_M2_IMAGE` and remote Docker settings unset. The container base is digest-pinned Debian trixie-slim; the package manager verifies signed repository metadata (package revisions may advance). The stock OpenVPN and strongSwan versions are checked by their respective harnesses.

```bash
set -euo pipefail
umask 077
bash scripts/interop/m2-host-test.sh
python3 -I scripts/interop/m3-natt-check.py selftest
python3 -I scripts/interop/m3-fragment-check.py selftest
cargo fetch --locked --quiet
export CARGO_NET_OFFLINE=true VPNRS_DISPOSABLE_DOCKER=1
# Run each of these six commands on a fresh runner:
scripts/interop/run-m2.sh --leak-audit auth-only
scripts/interop/run-m2.sh cli-auth-only
scripts/interop/run-m2.sh --leak-audit auth-only-token
scripts/interop/run-m3.sh client-natt
scripts/interop/run-m3.sh client-fragment
scripts/interop/run-m2.sh dns
git diff --exit-code -- Cargo.lock
```

Keep traces, logs and generated keys under the ignored per-run folder. Check the exact result in `target/interop-m{2,3}/<run-id>/summary.txt`, including `teardown: PASS` and `host-snapshot: PASS`. A synthetic self-test, a passing stock client alone, a compiled ignored test or a successful ordinary CI build does **not** count as Rust client interoperability.

## New independent cases

- `client-fragment` uses the same direct native-ESP control, same Rust client,
  leak audit, TCP echo, NAT-T evidence, DELETE and teardown as `client-natt`.
  The only peer change is strongSwan's [fragment_size_v4](https://docs.strongswan.org/docs/latest/config/strongswanConf.html)
  set to 576 bytes. The gateway log **after** the control must show a split and
  every encrypted fragment of its first IKE_AUTH response. This is IKEv2
  receive-side fragmentation, not IP fragmentation, packet loss, or outbound support.
- `dns` runs the stock OpenVPN certificate client first. The Rust client must
  echo a UDP datagram and resolve A/AAAA over the pushed tunnel DNS server.
  For a separate name, both UDP answers carry TC=1. The test checks the
  subsequent TCP-only answer, and the responder must see **new** UDP and TCP
  requests for both record types. Transport is IPv4, not IPv6.
- Separately, `scripts/interop/run-loopback.sh ipv6-psk` runs the five WireGuard
  tests against wireguard-go bound exclusively to `[::1]:51820` with a fresh
  PSK in addition to the two static key pairs. The desktop workflow runs the
  same case on hosted Linux, macOS and Windows, retaining both IPv4 desktop jobs.
  Require peer-confirmed handshake and UDP activity in both directions over
  IPv6 loopback; this does not establish off-host reachability or native driver support.

These are test criteria. The historical runs below predate these cases.

## Evidence

- Synthetic only: M2 bridge checks accept a direct route and reject 12 misconfigurations. M3 NAT-T checker accepts three positive scenarios and rejects 23 inconsistent snapshots or traces.
- [Initial M3 attempt](https://github.com/hao159/vpn-client-rs/actions/runs/49124719147), `627e475`: fixture startup failed before VICI was ready; teardown and host snapshot passed. The template renderer was expanding multiline directives inside a header comment. It now substitutes only exact placeholder lines.
- [Second run](https://github.com/hao159/vpn-client-rs/actions/runs/49125032586), `1f5c67c`: both OpenVPN jobs passed. The strongSwan oracle and the Rust TCP echo succeeded, but the trace checker could not verify the connected UDP descriptor annotation, so that M3 job **failed**. The Linux-only live test now identifies its own UDP socket by inode, records both ends before and after echo, requires the same socket and compares the tuple to the gateway snapshot. Any available `strace -yy` UDP tuple must agree. No production driver or cryptographic policy changed.
- [Three-job run](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473), `8955dac4f934e4a7f5a0062aa8bd567c4b6e33f5`: **3/3 passed**. All three leak audits, run-owned teardown and host snapshot comparisons passed. Timings are single observations, not benchmarks.

| Hosted case | Run ID | Observed result |
| --- | --- | --- |
| [OpenVPN 2.6.14 library](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609679) | `m2ao-20261213150718-2467-8c772605` | No client certificate or key. The stock client passed first; then Rust validated the server, connected in 35 ms, checked its IPv4 address and pushed DNS, echoed 19 TCP bytes exactly, and disconnected. One new verifier invocation and one exit observed. No rekey in this short test. |
| [OpenVPN 2.6.14 CLI](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609596) | `m2cliao-20261213150728-2457-edfd49bd` | Imported the certificate-less client profile, retained username without copying the password, answered one prompt, checked status, echoed 30 bytes through a loopback proxy, disconnected. Clean daemon audit, negative control caught. Two new verifications after the stock oracle. |
| [strongSwan 6.0.1-6+deb13u9](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609278) | `m3natt-20261213150724-2466-28b6aa8f` | Neutral stock client used native ESP. On the same bridge, the Rust client connected in 10 ms and echoed 58 TCP bytes; remote-only NAT detection, matching pre- and post-path endpoints, ESP-in-UDP, ipsec0 packet counters 12 → 19, DELETE and no remaining client SA. IPsec module snapshots unchanged. |

## Password-only token renewal

[The four-job run](https://github.com/hao159/vpn-client-rs/actions/runs/49125829704) at `718f5d8c174600c85d7a954203d2ccecb0e0b2ff` repeated all three passes: `m2ao-20261213150922-2492-713bc391`, `m2cliao-20261213150914-2648-51518f3c` and `m3natt-20261213150911-2469-bfb821ba`.
The [separate password-only token job](https://github.com/hao159/vpn-client-rs/actions/runs/49125829704/job/151117244888) uses an independent stock OpenVPN 2.6.14 client and server. The Rust engine validates the server name and CA, supplies a synthetic password without a client key or certificate, then runs an audited 36-second ICMP echo stream across server-requested key changes (`reneg-sec 15`, `hand-window 6`). This is not the older certificate-plus-password `auth-token` test.

**PASS** (`m2aot-20261213150913-2460-1871eecb`). The client received 360/360 echoes; longest gap 102 ms, none over one second. The client logged two completed renegotiations and no failure. The server independently recorded two TLS renegotiations, two token refreshes, exactly one new password verification after the stock oracle and a session exit. Trace audit, teardown and host snapshot passed. **Final matrix: 4/4 passed.**

## Limits

These are real, isolated **Linux** peer runs, not a claim of Windows/macOS interoperability, production readiness or certification. They do not exercise a commercial VPN gateway, an intermediate NAT device, raw ESP in the Rust client, a real user account, FortiGate, or the developer's VM. No application deployment or production configuration change is involved.
