---
phase: 4
title: "Traffic-leak audit"
status: in-progress
priority: P1
effort: "16h"
dependencies: [1]
---

# Phase 4: Traffic-leak audit

## Goal

Prove at the syscall level that a tunnel sends nothing outside itself:
- the process talks only to its peer's exact endpoint and to its own sockets;
- it opens no TUN device and changes no route;
- it does not use the system resolver.

The audit runs offline in CI for every engine, and live on the lab VM for WireGuard, OpenVPN and IPsec.

## Context

- SECURITY_MODEL rows "DNS leak" and "Traffic fallback to the direct network" rest on M1's live trace and say "no general syscall audit for other traffic".
- Each crate already has offline tests that open real sockets on 127.0.0.1. The OpenVPN and IPsec peers are `#[cfg(test)]` and `pub(crate)`, so `vpn-client` cannot reach them. The audit therefore runs the existing test binaries in each crate: <!-- Red Team: peers -->
  - OpenVPN: `ip_packet_is_echoed_through_the_engine` (`crates/vpn-openvpn/src/engine/tests.rs:169`; the server is at `:44-49`).
  - IPsec: `one_packet_echoes_through_connect_and_the_packet_channel` (`crates/vpn-ipsec/src/engine/tests.rs:36`).
  - WireGuard: `crates/vpn-wireguard/tests/loopback_peer.rs`.
  - Fortinet SSL VPN, through `VpnClient`, `Session` and the netstack: `crates/vpn-client/tests/fortissl_offline.rs`. Its fixture listens on `Ipv4Addr::LOCALHOST` (`crates/vpn-fortissl/src/testing/gateway.rs:256`).
- The engine-level tests cover each protocol's outer transport. The session layer (TCP, UDP and tunnel DNS) is covered by the fortissl scenario.
- `multi_session.rs` and `tunnel_dns.rs` use `MockEngine` and are not evidence.
- Existing live harnesses: <!-- Red Team: reuse checker -->
  - `scripts/interop/run-m1.sh:284,296-317` already runs `strace -f -e trace=network` with an inline Python checker.
  - `run-matrix.sh` drives only WireGuard (`:2,32`).
  - The OpenVPN and IPsec live runs are `run-m2.sh` and `run-m3.sh`.

## Files to Create / Modify

**Create:**
- `scripts/leak/audit.sh`: runs one test in its own process under strace.
- `scripts/leak/check-trace.py`: the M1 checker moved here and extended.
- `docs/reports/leak-audit-0.1.0.md`.

**Modify:**
- The four test files above:
  - print an `AUDIT endpoint <ip:port>` line and `AUDIT session begin|end` markers on stderr;
  - add `#[ignore]` negative-control tests (step 4).
- `crates/vpn-client/Cargo.toml`, only if a new test target needs a `[[test]]` entry with `required-features`.
- `scripts/interop/run-m1.sh`: call the shared checker.
- `scripts/interop/run-m2.sh` and `run-m3.sh`: add `--leak-audit`.
- `.github/workflows/ci.yml`: a Linux `leak-audit` job.
- `docs/SECURITY_MODEL.md`.

## Tasks & Steps

1. **Feasibility (verified 2026-12-09, probe run 48311607867, ubuntu 26.04 image 20261207):**
   - strace 6.19 is preinstalled and `ptrace_scope=1`, so an unprivileged `strace -f` of a child works without sudo.
   - The exact strace flags in step 2 produce the `bind`, `sendto` and `getsockname` lines the checker needs, including bound ports.
   - A system lookup shows as `openat` of `/etc/nsswitch.conf` and `/etc/resolv.conf` and `sendmmsg` to `127.0.0.100:53`. The runner lists `127.0.0.100`, `127.0.0.53` and `168.63.129.16` as nameservers, so the any-port-53 rule is the one that catches it.
2. **One process per scenario.** <!-- Red Team: strace scope --> `audit.sh <crate> <test-binary> <exact-name>` runs the test with `--exact <name> --test-threads=1 --nocapture` under:

   `strace -f -e trace=socket,connect,bind,getsockname,sendto,sendmsg,sendmmsg,openat,ioctl -e signal=none -s 0 -yy`

   This records no buffer contents, so no key bytes. Traces go to the ignored `target/leak/<run>/` and are never uploaded.
3. **Trace rules** (`check-trace.py`), applied between the session markers. The checker exits non-zero and prints the offending syscall line. <!-- Red Team: checker rules -->
   - Every `connect`/`send*` destination is either an exact `ip:port` that the test printed as an endpoint, or a loopback port bound by this process (taken from `bind`/`getsockname` results in the trace). "Any loopback address" is never enough.
   - Any destination on port 53, on any address, fails.
   - Any `AF_UNIX` connect to a resolver socket (`/run/systemd/resolve/*`, nscd, varlink) fails.
   - No `AF_NETLINK`/`NETLINK_ROUTE` socket and no `AF_PACKET` socket.
   - No `openat` of `/dev/net/tun`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/gai.conf` or `/etc/host.conf`.
4. **Negative controls, one per rule family.** `audit.sh --self-check` runs them, and each must make the checker fail:
   - a direct UDP send to an inner address;
   - a `tokio::net::lookup_host("example.invalid")` during the session;
   - an `openat("/dev/net/tun")`;
   - a `NETLINK_ROUTE` socket.
5. **CI.** A `leak-audit` job on ubuntu in `ci.yml` builds the four test binaries, runs `audit.sh` for each scenario and runs the self-check. On failure the job prints only the offending line.
6. **Live.** `run-m1.sh` (WireGuard), `run-m2.sh` (OpenVPN) and `run-m3.sh` (IPsec) gain `--leak-audit`:
   - the live test runs under the `audit.sh` rules, with numeric endpoints;
   - traces stay on the VM, under the ignored run directory;
   - host snapshots are taken before and after.

   Record the run ids and results in `docs/reports/leak-audit-0.1.0.md`. FortiGate is out of scope until the licence arrives.
7. **Docs.** SECURITY_MODEL's "DNS leak" and "Traffic fallback" rows cite the scenarios and the report. They also state the limits that remain:
   - the OS resolves a hostname endpoint;
   - the evidence is Linux-only;
   - offline, OpenVPN and IPsec are audited at the engine level only.

## Verification

- `audit.sh` passes for all four scenarios, and `--self-check` fails for every negative control.
- The CI leak job is green.
- The live runs are recorded with unchanged host snapshots, and no trace file is in the tree (`git status`).

## Risk

- **Trace noise from the Tokio runtime.** The markers and one process per scenario scope the trace. The rules combine a list of forbidden actions with an exact destination set.
