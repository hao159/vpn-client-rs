# Manual, isolated stock ocserv IPv4 lab

**One Linux IPv4 split session passed** on the [separate hosted fixture
`60495a4`](https://github.com/hao159/vpn-client-rs/actions/runs/49129730930/job/151129746197).
Stock OpenConnect 9.12-3+deb13u2 logged in to ocserv 1.3.0-2. Rust used
the resulting one-use cookie over verified TLS. The job verified an IPv4
lease, one split route, two DNS requests, exact fresh 32-byte TCP and UDP
echoes and the same VPN source across all three services. No rejected
sources, peer errors, resets or timeouts. The session disconnected and
the server listener and TUN were removed. This manual runner ports those
checks; the hosted result does not certify a new build or a local VM.

The [earlier attempt](https://github.com/hao159/vpn-client-rs/actions/runs/49129115818/job/151127769322)
saw IPv6 multicast and an invalid record. The IPv4-only lab now disables
automatic IPv6 on **new interfaces in the container namespace only**.
The passing trial saw no IPv6 multicast; correlation does not identify the
offending packet. Client TLS, framing and route checks are unchanged.

The [first controlled trial](https://github.com/hao159/vpn-client-rs/actions/runs/49129407013/job/151128699105)
echoed both payloads but failed its teardown checker. The fixture now
separates the data phase from explicit disconnect: no prior warning is
accepted. After complete data checks and a successful disconnect, it
requires final `Disconnected`, an empty session registry and either the
ordinary transition or the exact clean driver-exit sequence when the
userspace stack retires first. No other warning is accepted.

## Run by hand, from the repository root

Use a trusted, disposable Linux x86-64 VM, as a **non-root** user, with
Rust 1.100.1, a C toolchain, Python 3.10+, OpenSSL 3 and GNU coreutils.
Preflight needs no Docker, no TUN and no VPN credentials. Internet is
needed for missing dependencies and initial image preparation only.

```bash
# Skip this first line if Cargo dependencies and the toolchain are cached.
cargo fetch --locked
bash scripts/interop/ocserv/run.sh --preflight

# Optional stock peer gate on your lab VM. Prepare before disconnecting.
bash scripts/interop/ocserv/run.sh --prepare
# Now disconnect the VM from the network; no pull, build or remote VPN.
bash scripts/interop/ocserv/run.sh --run
```

- `--preflight` validates ephemeral PKI, cookie framing, DNS, segmented
  TCP reads, rejected sources and the result checker. It compiles and lists
  exactly one ignored stock test and runs exactly one synthetic loopback
  case, `userspace_tcp_udp_dns_and_route_filter_over_verified_tls`. Expect
  `1 passed` and `live gateway NOT RUN`.
- `--prepare` requires a trusted local Docker Engine at
  `/var/run/docker.sock` (Docker access is powerful; use an isolated VM).
  It only builds the image, not a VPN session. It prints the local image
  tag, derived from the Dockerfile, fixture files and exact compiled binary.
- `--run` requires the cached workspace, the same toolchain/build inputs,
  local image and `/dev/net/tun`. It uses offline Cargo checks and Docker
  `--pull=never`; a missing or changed image tag fails closed. If needed,
  repeat preparation **on the same VM**. No workflow is included; prepare
  and run refuse CI. The image contains no runtime keys or passwords and
  stays cached for reruns. To reclaim space, use `docker image rm` with
  only the exact tag printed by preparation.
- Count a pass only on exit 0 **and** `PASS: server stopped, tunnel removed`.
  For a failure, share only the fixed `ocserv lab:` markers and counts.
  E.g. a missing `tcp connected` differs from `tcp written` with no
  `tcp read`; compare with the server-side `tcp accepted`, `tcp read`
  and `tcp` counters. Do not share raw login traces, tokens or keys.

## What is isolated and checked

1. Build the Rust test as the local user. Copy only the executable and the
   three public fixture files into a temporary Docker build context. The
   [Dockerfile](Dockerfile) pins the base digest, ocserv 1.3.0-2 and
   OpenConnect 9.12-3+deb13u2. If the package mirror changes, review a pin
   update instead of testing an unspecified version.
2. At runtime use [network none](https://docs.docker.com/engine/network/drivers/none/)
   with no published ports, host mounts or host routes. Inside this namespace
   only, the supervisor assigns 192.0.2.7/32 to loopback and starts ocserv at
   127.0.0.1:8443. The server needs TUN, NET_ADMIN, UID/GID switching, socket
   ownership and child shutdown rights; no privileged container or SYS_ADMIN.
   The root filesystem is read-only. Keys and the one-run password hash are
   created only in tmpfs. No diagnostics or credentials are uploaded.
3. The stock [OpenConnect client](https://manpages.debian.org/trixie/openconnect/openconnect.8.en.html)
   performs the single local login using its cookie-only mode, the temporary
   CA and a fixed local name resolution. This local password-only server
   has no browser authentication. The client advertises no external browser
   using its documented --no-external-auth option. OpenConnect 9.12 builds
   with HPKE can otherwise output a key-and-cookie bundle (see auth.c and
   cstp.c in the [release source](https://deb.debian.org/debian/pool/main/o/openconnect/openconnect_9.12.orig.tar.gz)).
   The fixture rejects compound output; it never extracts a cookie from it,
   retries with another method or changes certificate verification.
   The generated password and resulting
   cookie travel in anonymous pipes, never in process arguments, files or
   environment variables. No browser, shell evaluation or cookie reuse.
   The Rust client verifies the same CA and DNS identity independently.
4. OpenConnect, test services and the Rust test run as UID 33, distinct from
   both root and the server worker. Rust checks its own UID and capability
   mask. The exact test must pass once with a 10.217.0.0/24 lease, one
   192.0.2.7/32 split route, DNS resolution and fresh TCP and UDP echoes.
   The service side separately checks that all three requests came from one
   VPN lease. Zero tests, missing stages, unexpected exit or timeout fail.
5. Success additionally requires session removal, server shutdown, no
   remaining listener or TUN and a clean container exit. The runner removes
   the exact container and temporary build context on success or failure.

Even a passing local test proves only this IPv4 split CSTP case with a stock
OpenConnect login. It does **not** test a native Rust login flow, Cisco ASA
or FTD, DTLS, IPv6, SSO, rekey or production readiness.
