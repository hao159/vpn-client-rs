# SSTP client pair on stock SoftEther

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
bash scripts/interop/softether/run.sh
```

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
TCP or DNS over this stock gateway, reconnection or idle soak. The
[scripted Go lab](../sstp/README.md) independently checks the exact SHA-256
binding and idle probe. This test does not infer which binding checks the
stock server enforces.
