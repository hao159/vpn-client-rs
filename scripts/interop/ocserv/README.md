# Disposable stock ocserv IPv4 gate

**Live gate pending.** The [first hosted run](https://github.com/hao159/vpn-client-rs/actions/runs/49126014593)
stopped during the stock login step before Rust ran. That version did not
distinguish a login failure from an unsupported output format. The
[second run](https://github.com/hao159/vpn-client-rs/actions/runs/49126751351)
completed the stock login, Rust TLS/CSTP connection, IPv4 route and DNS
assertions, but not the TCP echo assertion. UDP echo and disconnect were
not reached. The next test separates connect, write, read and payload checks,
records only fixed counters and error categories, and still requires both
exact echoes and teardown even when one transport fails. Local preflight
alone is not interoperability.
This is a dedicated Linux CI fixture, not a tool to connect to a VPN.

## Local preflight

With a prefetched Rust workspace, Linux x86-64 and OpenSSL:

    cargo fetch --locked
    bash scripts/interop/ocserv/run.sh --preflight

This creates and verifies a throwaway CA/leaf, tests synthetic cookie framing,
DNS replies and the result checker, and compiles and lists the exact ignored
Rust test. It does not contact a gateway, use Docker or invoke any VPN client.
Ordinary cargo test will leave the live test ignored.

## Live gate

Only a push to the dedicated ci/ocserv-peer-lab branch of hao159/vpn-client-rs
is configured to run the job. Review the exact commit before triggering it.
The [workflow](../../../.github/workflows/ocserv-peer-lab.yml) requires a
GitHub-hosted Linux x64 runner with local Docker, TUN and access to the pinned
Debian image and signed package repositories during **build only**. No
repository secrets or external credentials are required.

1. Build the Rust test as the runner user. Copy only the executable and the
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
   the exact container and image tag on success or failure.

Even a passing job proves only this IPv4 split CSTP case with a stock
OpenConnect login. It does **not** test a native Rust login flow, Cisco ASA
or FTD, DTLS, IPv6, SSO, rekey or production readiness.
