# Manual, isolated stock ocserv IPv4 and dual-stack lab

## Black-holed path checkpoint

On 2026-12-18 the `--blackhole` case passed three times in a row on the lab VM,
run the same way as the [managed recovery checkpoint](#managed-recovery-checkpoint),
with stock ocserv 1.3.0-2 and OpenConnect 9.12-3+deb13u2. With the same test
binary, `--recovery`, IPv4, `--dual` and `--disjoint` passed again.

- **What happens:** after the first DNS and echo checks, the relay stops
  forwarding in both directions without a reset or close. It still accepts the
  client's bytes, so writes succeed. The server advertises a 5-second DPD.
  Only the client's dead-peer timer can notice: an unanswered probe expires,
  the session goes `Reconnecting`, gets a cookie from a new stock login, and is
  `Connected` again over a second relayed connection.
- **What passed:** exactly one `ConnectionExpired` and no transport error,
  which shows that the timer detected the loss, not a reset. After that the
  same checks as the reset case passed: same policy, an old UDP socket
  refused, DNS, TCP and UDP echo again from the same lease (server counts
  dns=4, tcp=2, udp=2, nothing rejected), a clean teardown and an unchanged
  host snapshot.
- **Limits:** the relay closes its gateway side when the path goes silent,
  so ocserv frees the session and lease at once instead of waiting out its
  own DPD. The client sees only silence. This is not a soak, a changed lease,
  or a real network partition.

## Managed recovery checkpoint

On 2026-12-17 the `--recovery` case passed three times in a row on the lab VM
with the test binary from `caa8980` and stock ocserv 1.3.0-2 and OpenConnect
9.12-3+deb13u2. The IPv4, `--dual` and `--disjoint` cases also passed with the
same binary.

- **What happens:** the managed session (`connect_rebinding`) connects through
  a loopback relay inside the isolated container and passes DNS, TCP and UDP
  echo. The relay then resets the client's TCP connection. The session goes
  `Reconnecting`, asks its cookie provider once, gets a cookie from a new stock
  OpenConnect login, and is `Connected` again over a second relayed connection.
- **What passed after the reset:** the same tunnel policy (lease, route, DNS),
  an old UDP socket refused, then DNS, TCP and UDP echo again, all from the
  same negotiated lease. The server saw dns=4, tcp=2, udp=2, no rejected
  sources or peer errors. Teardown was clean, the server and TUN were removed,
  and the host snapshot was unchanged.
- **How it was run:** the VM has Docker and TUN but no Rust toolchain, and is
  shared with other projects. The binary was built on the dev host with the
  same `cargo test --no-run` command as `run.sh`, and a runner repeated
  `run.sh`'s image tag, `docker create` flags and host-snapshot check. On that
  VM the snapshot comparison ignored the IPv6 router-advertisement `expires`
  countdown, which changes every second. This is not a hosted CI result.


## Dual-stack and policy checkpoint

The [isolated Linux job](https://github.com/hao159/vpn-client-rs/actions/runs/49137916570/job/151155863086)
at `c9102e291d4a70f47fcb5ae8e0f1da61d89bba4c` ran stock ocserv 1.3.0-2 and OpenConnect 9.12-3+deb13u2. Each case used a
new network-isolated container, credentials and login, not a shared session.

- **Dual stack passed.** Rust verified the TLS identity, both leases and
  both split host routes. Two DNS requests over IPv6 returned an A and an
  AAAA record. Both families passed TCP and UDP echo; IPv6 UDP also passed
  after 12 idle seconds. The supervisor matched all seven requests against
  the exact assigned sources. No rejected sources, peer errors, resets or
  timeouts. Six inbound drops were recorded with IPv6 multicast observed;
  see [what the counters mean](#modes).
- **Disjoint policy passed.** The second connection refused a non-overlapping
  local IPv6 policy even though IPv4 matched. The client registered no
  session and all test services recorded zero requests. Both cases verified
  teardown and unchanged host snapshots.
- The [IPv4 control at the same commit](https://github.com/hao159/vpn-client-rs/actions/runs/49137916570/job/151155863305)
  also passed: two DNS requests, TCP and UDP echo, verified sources, no
  reported drops, full teardown and unchanged host snapshot.

The [earlier dual-stack trial](https://github.com/hao159/vpn-client-rs/actions/runs/49137478866/job/151154518941)
stopped after login, before a session was returned. Its diagnostics did not
identify the exact error. In [ocserv 1.3.0](https://deb.debian.org/debian/pool/main/o/ocserv/ocserv_1.3.0.orig.tar.xz),
`src/worker-vpn.c` and `src/worker.h` show how a legacy data hint alone can
produce an offer above 1406 bytes on the fixture's 1460-byte link. Sending
the [documented link estimate](https://github.com/openconnect/protocol/blob/master/draft-openconnect.xml)
as well resolved this trial without raising the client ceiling. A separate
TLS test rejects a 1432-byte data offer even with a 1460-byte base MTU.
This is not path MTU discovery or proof of the precise earlier failure.

The dedicated branch is the source of these hosted results. This manual
port keeps the same client, fixture and checks but refuses CI execution.

## Earlier IPv4 checkpoint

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
bash scripts/interop/ocserv/run.sh --preflight --dual
bash scripts/interop/ocserv/run.sh --preflight --disjoint
bash scripts/interop/ocserv/run.sh --preflight --recovery
bash scripts/interop/ocserv/run.sh --preflight --blackhole

# Prepare both images before disconnecting. The negative case uses the
# same dual-stack image, but starts a fresh, independent container.
bash scripts/interop/ocserv/run.sh --prepare
bash scripts/interop/ocserv/run.sh --prepare --dual
# Now disconnect the VM from the network; no pull, build or remote VPN.
bash scripts/interop/ocserv/run.sh --run
bash scripts/interop/ocserv/run.sh --run --dual
bash scripts/interop/ocserv/run.sh --run --disjoint
# The recovery case uses the default IPv4 image.
bash scripts/interop/ocserv/run.sh --run --recovery
# The black-hole case needs its own image (the server DPD is 5 seconds).
bash scripts/interop/ocserv/run.sh --prepare --blackhole
bash scripts/interop/ocserv/run.sh --run --blackhole
```

- `--preflight` validates ephemeral PKI, cookie framing, DNS, segmented
  TCP reads, rejected sources and the result checker. It compiles and lists
  the five ignored stock tests and runs exactly one synthetic loopback
  case matching the requested mode. Expect
  `1 passed` and `live gateway NOT RUN`.
- `--prepare` requires a trusted local Docker Engine at
  `/var/run/docker.sock` (Docker access is powerful; use an isolated VM).
  It only builds the image, not a VPN session. It prints the local image
  tag, derived from the Dockerfile, fixture files and exact compiled binary.
- `--run` requires the cached workspace, the same toolchain/build inputs,
  local image, iproute2, cmp and `/dev/net/tun`. It uses offline Cargo checks and Docker
  `--pull=never`; a missing or changed image tag fails closed. If needed,
  repeat preparation **on the same VM**. No workflow is included; prepare
  and run refuse CI. The image contains no runtime keys or passwords and
  stays cached for reruns. To reclaim space, use `docker image rm` with
  only the exact tag printed by preparation.
- Count a pass only on exit 0 with both `PASS: server stopped, tunnel removed`
  and `host-snapshot: PASS`. The latter compares the runner's routes,
  addresses, links, resolver configuration and TUN inventory before and
  after the isolated run. It does not audit every intermediate operation.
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
   mask. Each run selects exactly one live test. Positive cases require
   DNS resolution and fresh 32-byte TCP and UDP echoes from each family.
   Each service independently checks that its source is in the fixture
   pool and the supervisor compares it privately to the precise negotiated
   lease. Zero tests, missing stages, unexpected exit or timeout fail.
5. Success additionally requires session removal, server shutdown, no
   remaining listener or TUN and a clean container exit. The runner removes
   the exact container, private snapshots and temporary build context on
   success or failure.

### Modes

- Default: IPv4 lease from 10.217.0.0/24; the single allowed service
  192.0.2.7/32 handles DNS and both echo transports.
- `--dual`: the same IPv4 policy plus a /128 from fd6e:217:50::/48.
  The only IPv6 service, 2001:db8:7::7/128, is also the **only DNS server**
  and answers both A and AAAA. Test both TCP and UDP on each family, wait
  12 seconds with the server DPD interval set to 5 seconds, then require
  another fresh IPv6 UDP echo on that session. This checks continuity, not
  the exact number of control frames or long-term keepalives.
- A dual-stack Linux TUN can generate multicast. Count individual inbound
  drop events separately and reject totals above the namespace multicast
  counter delta. This consistency check cannot attribute specific drops or
  prove zero loss. Outbound drops, warnings before teardown, failed data
  checks and arbitrary shutdown failures are never accepted.
- `--disjoint`: use the dual-stack server but allow a different IPv6
  destination in Rust. Require a split-policy rejection, no registered
  session and no application requests. An IPv4-only fallback or a generic
  connection failure is not a pass.

- `--recovery`: the IPv4 server, with the Rust client connecting through a
  loopback relay (127.0.0.1:8444) that never reads TLS. After the first DNS
  and echo checks the test prints `lab-break-transport`; the relay resets the
  client's connection with a TCP RST. The test prints `lab-cookie-request`
  when its cookie provider is called; the supervisor runs a new stock login
  and writes the cookie to the test's stdin as a 2-byte length and the bytes.
  Exactly one reset, one fresh login and two relayed connections are
  required, plus the same policy, a refused old socket and the full data
  checks again. It does not test a changed lease or reconnection with the
  same cookie.
- `--blackhole`: as `--recovery`, but the server DPD is 5 seconds and on
  `lab-break-transport` the relay silences the connection instead: it discards
  the client's bytes, forwards nothing, sends no reset or close to the client,
  and closes only its gateway side. The test requires exactly one
  `ConnectionExpired` and a "peer did not respond" loss, never a transport
  error, then the same reconnect and data checks.

These cases do **not** test native Rust login, Cisco ASA/FTD, DTLS,
IPv6-only service, SSO, rekey, rebinding or production readiness.
