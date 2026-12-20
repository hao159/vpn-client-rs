# Client-requested IKEv2 UDP encapsulation

**Linux live status: PASS.** See the [hosted peer lab report](linux-peer-lab-2026-12.md)
and [strongSwan job](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609278).
The first local sandbox lacked Docker, a TUN device and child tracing;
the successful run used a fresh GitHub-hosted Linux runner, not a developer VM.
No FortiGate licence or private credentials were used. The [original M3
echo](interop-ipsec-m3-2026-12.md) remains valid evidence for a gateway that
forces UDP, not evidence for this case.

## Offline checks

Run from the repository root:

```sh
cargo test --locked -p vpn-ipsec --lib client_requests_udp_encapsulation_across_init_retries
python3 -I scripts/interop/m3-natt-check.py selftest
```

The first test completes an authenticated exchange against a scripted peer
over real loopback UDP. The peer observes an initial request, a COOKIE retry
and an INVALID_KE retry. For each it recomputes RFC 7296 §2.23 hashes from
the **received SPI bytes** and **actual socket endpoints**. The destination
must match, the source must differ, and only one notify per kind is allowed.
The second command tests the evidence checker with synthetic fixtures, not a
gateway. Neither is live strongSwan interop.

## Opt-in peer run

Use a disposable native Linux runner you control, as a non-root user able to
use a rootful Docker daemon at `/var/run/docker.sock`. This is **not** for an
application host: Docker creates and later removes a temporary bridge,
interfaces and container routes. No SSH or `VPNRS_VM` is used; nothing is
published with `-p`. Requirements:

- Bash 4+, the repository Rust toolchain and C compiler, OpenSSL, Python 3,
  iproute2, and `strace -yy` allowed on the runner's own child process.
- Docker access to the pinned Debian M3 image and packages, including
  strongSwan 6.0.1 with `kernel-libipsec`. A working `/dev/net/tun` and
  container support for raw ESP on Linux. The M3 seccomp restrictions on
  XFRM and PF_KEY remain in place. No IPsec module changes are allowed.

```sh
VPNRS_DISPOSABLE_DOCKER=1 scripts/interop/run-m3.sh client-natt
```

The standalone case is intentionally excluded from `all`. It sets
`encap = no` on **every** gateway connection and the control client, and
enables [raw ESP in kernel-libipsec](https://docs.strongswan.org/docs/latest/plugins/kernel-libipsec.html)
on both. Without the latter, the plugin itself can force encapsulation.
The gateway snapshots its [SA state](https://github.com/strongswan/strongswan/blob/6.0.1/src/libcharon/plugins/vici/vici_query.c)
during each TCP echo, before either client disconnects.

Require a zero exit and both checks in the run's `summary.txt`:

1. A stock strongSwan client reaches the direct bridge address and echoes a
   marker over native ESP, with no NAT flags and no UDP encapsulation.
2. The unprivileged Rust `live_ipsec_echo` reaches the same gateway directly.
   The Linux integration test identifies its own connected UDP socket in
   `/proc/self/net/udp` by matching its inode in `/proc/self/fd`. It records
   only this tuple and inode in two trace markers before and after echo.
   Both must agree with each other, any visible socket annotations and
   the gateway's observed peer exactly. The gateway must see remote NAT only, no local
   NAT or gateway-forced NAT, and one installed ESP child with `encap=yes`.
   The byte-for-byte TCP echo, packet counter growth, DELETE, SA teardown,
   leak audit, module comparisons and host snapshot checks must also pass.

Keep artifacts private under `target/interop-m3/<run-id>/`. Record the
revision, run ID, peer version and sanitized summary before updating the
matrix. Missing prerequisites, a translated path or a control that already
uses UDP are not passes. This test cannot demonstrate support for another
gateway implementation, raw ESP in the Rust client, or a desktop OS. For the
same gateway behind a real Linux address translator see the
[NAT lab](interop-nat-lab.md).
