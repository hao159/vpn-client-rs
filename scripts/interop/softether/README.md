# SSTP client pair and managed recovery on stock SoftEther

[Verified hosted run](https://github.com/hao159/vpn-client-rs/actions/runs/49139704011/job/151161537357)
at [353786d](https://github.com/hao159/vpn-client-rs/commit/353786df5c27d9c8ca22e91bb8ed15bc77f67dc1)
on Ubuntu 24.04. This uses the unmodified upstream
[SoftEther Developer Edition 5.2.5192](https://github.com/SoftEtherVPN/SoftEtherVPN/releases/tag/5.2.5192)
server, not a scripted SSTP peer or Windows RRAS.

## Run

Use a disposable Linux x86-64 host with local Docker Engine and BuildKit,
Bash, GNU coreutils, Python 3 and the repository Rust toolchain. From the
repository root as a non-root user with Docker access:

```sh
cargo fetch --locked
bash scripts/interop/softether/run.sh              # two one-shot clients
bash scripts/interop/softether/run.sh --recovery   # managed recovery after a reset
bash scripts/interop/softether/run.sh --blackhole  # managed recovery after a silent path
```

Each mode starts a new container with new keys. `--blackhole` takes about
three minutes, because the client only notices a silent path through its idle
probe (60 s, then 60 s without a reply).

Alternatively dispatch [SSTP stock peer lab](../../../.github/workflows/sstp-stock-lab.yml)
on `main`. No site, server credentials, Docker registry sign-in, TUN or VM
from an operator is needed. Only use trusted code with a local Docker socket.

Build dependencies, the pinned Debian base and the upstream release are
downloaded before the test. The [Dockerfile](Dockerfile) verifies the
archive SHA-256 and compiles the server without network access. At run
time there is only loopback. The image receives no host bind mounts, ports,
Docker socket, capabilities or credentials. Its root is read-only, and its
temporary directory is a private tmpfs. All keys, server configuration and
profiles are generated inside that one disposable container.

## What a pass means

1. The [fixture](fixture.py) verifies short-lived certificates in strict
   X.509 mode. It starts the stock server, sets its TLS leaf, enables SSTP
   and creates a single virtual hub with SecureNAT for DHCP. Two accounts
   use different certificates. A verified TLS preflight checks the exact
   installed server certificate.
2. The [consumer](../../../crates/vpn-client/tests/sstp_softether.rs) loads
   two independent profiles with the public Rust API, reaches the listener
   on loopback, negotiates EAP-TLS 1.3 and IPCP, and checks that the active
   sessions have distinct IPv4 addresses in the hub's private /24.
3. The first session sends a fresh 128-byte UDP datagram through the hub to
   the second, which echoes it back. Both check the source address, source
   port and exact payload. Both sessions disconnect, the registry empties,
   and the fixture stops the server and checks that the listener is gone.
   A filtered, skipped or incomplete test cannot pass the wrapper.

This is not evidence for other server editions, RRAS, IPv6, external routing,
TCP or DNS over this stock gateway, or an idle soak. For reconnection see the
[managed recovery checkpoint](#managed-recovery-checkpoint). The
[scripted Go lab](../sstp/README.md) independently checks the exact SHA-256
binding and idle probe. This test does not infer which binding checks the
stock server enforces.

## Managed recovery checkpoint

On 2026-12-20 the `--recovery` and `--blackhole` cases each passed three times
in a row with stock SoftEther DE 5.2.5192 from the pinned release. The plain
two-client case passed again with the same binary. These runs used the dev
host's local Docker with `run.sh` unchanged. The
[hosted run](https://github.com/hao159/vpn-client-rs/actions/runs/50726624287/job/156530846029)
at `b201e02` on Ubuntu 24.04 then passed all three modes once, with no inbound
drops.

- **Setup:** user `one` is the managed client (`connect_rebinding` from a
  checked profile). It reaches the server through a loopback TCP relay inside
  the same container, which never reads TLS. User `two` is a one-shot session
  that echoes UDP datagrams back from its own lease on the same hub.
- **Reset:** after a first 128-byte UDP echo, the relay resets the client's
  TCP connection and closes its server side. The session reconnects once,
  with a new TCP connection, a new HTTPS and EAP-TLS handshake and new PPP
  negotiation.
- **Silent path:** the relay forwards nothing in either direction but closes
  nothing on the client side, so the client's writes still succeed. Only the
  client's idle probe can notice. Exactly one `ConnectionExpired` must
  appear, and a reset case must have none.
- **What passed after both:** the same lease, route, DNS list and MTU; the old
  UDP socket refused; a new socket's echo from the same lease; exactly one
  reconnect through the relay (two relayed connections in total); a clean
  two-step teardown of both sessions and an empty registry; the server
  stopped and its listener gone.
- **Inbound drops:** the client's filter may drop a packet the hub sends
  outside the session's route or address. The event check allows only
  inbound drops and the fixture prints their count. Across the final six
  recovery runs one reset run dropped one packet; the rest dropped none. An
  earlier version of the check refused any drop and failed on such runs.
- **Lease:** the user note `MAC:CA-5E-00-00-00-01` is a stock SoftEther setting
  that fixes the virtual MAC of that user's sessions, so SecureNAT's DHCP
  hands back the same lease. One reset run without it also kept the lease,
  because the server frees the old session's address at once. The pin keeps
  the result from depending on that allocation order.
- **Limits:** in both cases the server side closes at once, so SoftEther frees
  the old session without waiting for its own timeout. This is not a soak, a
  changed lease, a real network partition, TCP or DNS over this gateway, or an
  RRAS result.
