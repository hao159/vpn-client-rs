# macOS / Windows hosted-runner WireGuard interop peer

Date: 2026-12-09. Scope: a live peer for the boringtun-based, no-TUN client on `macos-latest` and
`windows-latest`, reachable at 10.99.0.1 (TCP echo :7, UDP echo, DNS).

## Recommendation (ranked)

1. **A small Go peer on `wireguard-go` netstack (`golang.zx2c4.com/wireguard/tun/netstack`)**.
   Build one binary that runs on every OS. It needs no driver, no root or admin, and no utun or
   wintun. It serves TCP echo, UDP echo and DNS on 10.99.0.1 inside the userspace stack. wireguard-go
   is a separate code base from boringtun, written by the WireGuard author. Make this the blocking
   job on both OSes.
2. **Native peer: `wg-quick` on macOS, the WireGuard for Windows tunnel service on Windows.** Both
   are plausible because hosted runners have passwordless sudo and admin rights, but I found no
   public CI example of either. Use them only as a non-blocking job, and only if you want to test
   the OS network stack or reuse `scripts/interop/m1-dns-peer.py`, which binds to a tunnel IP.
3. **wireproxy**: maintained, and built on wireguard-go per its changelog. Its `TCPServerTunnel`
   only covers TCP and forwards to a host target. It has no UDP or DNS server inside the tunnel,
   so it covers only part of the scope.
4. **onetun is rejected.** It uses boringtun, so it is not an independent implementation.

## 1. macOS runner

- **Label:** `macos-latest` now means macOS 26 on arm64 (M1, 3 vCPU, 7 GB), not macos-15
  ([runner-images README](https://github.com/actions/runner-images/blob/main/README.md),
  [GitHub-hosted runners reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)).
  The README warns that `-latest` moves during image migrations, so pin `macos-26`.
- **Privileges:** "The Linux and macOS virtual machines both run using passwordless `sudo`"
  (same reference). SIP is not documented there [UNVERIFIED]. It should not matter here, because
  wireguard-go opens utun through a kernel control socket as root and needs no kext or
  NetworkExtension entitlement [UNVERIFIED for hosted runners].
- **Packages:** brew `wireguard-tools` 1.0.20260223 depends on `wireguard-go` 0.0.20250522 and
  `bash`. Both have arm64 Tahoe bottles
  ([wireguard-tools](https://formulae.brew.sh/formula/wireguard-tools),
  [wireguard-go](https://formulae.brew.sh/formula/wireguard-go)). The brew `bash` dependency
  matters because macOS ships bash 3.2.
- **Interface names:** wireguard-go needs `utun` or `utunN` as the name
  ([README](https://raw.githubusercontent.com/WireGuard/wireguard-go/master/README.md)). `wg-quick`
  stores the real utun name in `/var/run/wireguard/<conf>.name`, so use `wg show <conf>`.
- **Examples:** I found none for wg-quick on GitHub macOS runners. GitHub's own WireGuard guide
  only covers `ubuntu-latest` ([docs](https://docs.github.com/en/enterprise-server@3.21/actions/how-tos/manage-runners/github-hosted-runners/connect-to-a-private-network/connect-with-wireguard)).
  Native macOS on a hosted runner is therefore **unconfirmed** and needs a spike job.
- **Binding the echo server:** once `wg-quick up` has assigned 10.99.0.1, bind the server to
  10.99.0.1 explicitly. Leave `DNS=` out of the peer config so the runner's resolver is not
  changed. Replies to 10.99.0.2 leave through the `/32` route that wg-quick adds from AllowedIPs.

## 2. Windows runner

- **Label:** `windows-latest` is Windows Server 2025 x64 (runner-images README). Runners "run as
  administrators with User Account Control (UAC) disabled" (hosted-runners reference).
- **Install:** the MSI is "easily automatable", and the `DO_NOT_LAUNCH` property stops the GUI from
  starting after install. Then run `wireguard /installtunnelservice C:\path\peer.conf`, which
  creates the service `WireGuardTunnel$peer`. Remove it with `/uninstalltunnelservice peer`
  ([enterprise.md](https://git.zx2c4.com/wireguard-windows/plain/docs/enterprise.md)).
  Chocolatey's `wireguard` package was at 1.1.1, updated 20 Sep 2026
  ([choco](https://community.chocolatey.org/packages/wireguard)). The install path
  `C:\Program Files\WireGuard\` is [UNVERIFIED].
- **wireguard-go with wintun:** it runs on Windows, but upstream says to "use it from the more fully
  featured Windows app" instead (wireguard-go README). It still needs `wintun.dll` and admin rights.
  It has no advantage over option 1.
- **Examples:** I found no public workflow that uses `/installtunnelservice` on hosted runners.
  Only desktop guides exist ([r-pufky](https://r-pufky.github.io/docs/service/wireguard/os/windows)).
  This is **unconfirmed**.
- **Address readiness:** wait for `Get-NetIPAddress -IPAddress 10.99.0.1` to report `AddressState
  = Preferred` before binding the servers; a bind can fail while it is still tentative [UNVERIFIED].

## 3. Userspace peers that need no driver

| Tool | Implementation | Maintained (18 mo) | TCP in tunnel | UDP / DNS in tunnel | Independent of boringtun |
|---|---|---|---|---|---|
| wireguard-go netstack (custom ~150 LOC Go) | wireguard-go + gVisor netstack | Commits on master 2026-05-22, 2026-10-06, 2026-10-24. Last tag 0.0.20250522 ([commits](https://github.com/WireGuard/wireguard-go/commits/master), [tags](https://github.com/WireGuard/wireguard-go/tags)) | `Net.ListenTCP` | `Net.ListenUDP` gives UDP echo and DNS | Yes |
| wireproxy | wireguard-go (inferred from changelog) | v1.1.3, 2026 ([releases](https://github.com/whyvl/wireproxy/releases)) | `TCPServerTunnel` | No: `UDPProxyTunnel` binds a local port, not a port in the tunnel | Yes |
| onetun | boringtun ([repo](https://github.com/aramperes/onetun)) | not checked | n/a | n/a | **No** |

The netstack API (`ListenTCP`, `ListenUDP`, `DialUDP`, …) is listed on
[pkg.go.dev](https://pkg.go.dev/golang.zx2c4.com/wireguard/tun/netstack). The upstream
`examples/http_server.go` shows the listen pattern. pkg.go.dev is pinned to a 2022 pseudo-version,
so build against the latest master commit (go.mod pseudo-version) for the October 2026 noise
handshake fix.

**Trade-offs of netstack:** you do not exercise the OS network stack, but this client is
no-TUN, so that is not what is under test. You do exercise the WireGuard protocol: handshake,
cookie, rekey, keepalive and transport. The Python DNS peer cannot bind inside netstack, so the DNS
responder has to be reimplemented in Go. To stay DRY, use `golang.org/x/net/dns/dnsmessage` and
mirror the deterministic answers of `m1-dns-peer.py`; TC=1 fallback to TCP is possible through
`ListenTCP` on :53. The cost is a Go toolchain in CI (`actions/setup-go`) and about 150 lines of
fixture code.

## 4. Loopback pitfalls

- **Client to 127.0.0.1:51820:** the peer needs no `Endpoint`, because it learns the client's
  address from the authenticated handshake (roaming). Make the client initiate, and use
  `PersistentKeepalive` on the client only. In netstack, pass `ListenPort` through IPC config
  (`listen_port=51820`) so the port is deterministic.
- **IPv4 vs IPv6:** use `127.0.0.1` literally, not `localhost`, which can resolve to ::1 on both
  OSes and would miss a v4-only listener.
- **Windows Firewall:** the image does not disable it; the only rule I found is a Chrome outbound
  block (`gh search code firewall --repo actions/runner-images`). The runner is non-interactive,
  so no prompt appears; traffic is silently dropped or allowed. Loopback is normally exempt from
  WFP inbound filtering [UNVERIFIED]. To be safe, add
  `New-NetFirewallRule -Direction Inbound -Protocol UDP -LocalPort 51820 -Action Allow` (admin is
  available). The netstack option needs only this one UDP rule, since the tunnel's TCP and UDP never
  reach the OS.
- **macOS:** the Application Firewall is not documented as enabled on runners [UNVERIFIED].
  Local Network privacy prompts in macOS 15 and later should not affect 127.0.0.1 [UNVERIFIED].
- **Port collisions:** bind the fixed port and fail fast on EADDRINUSE. Never fall back to another
  port, per this repo's process rules.

## 5. Flakiness and recommended design

**Expected flakiness.** With netstack it should be low: everything is in-process and on loopback.
The main risks are the cold start and `brew` or `choco` network installs. A native peer carries
moderate risk from service start races, DAD/tentative addresses, wg-quick on bash 4, and image
drift under `-latest`.

**Design.**

1. Add a fixture binary, for example `scripts/interop/wgpeer-netstack/`. It takes a private key,
   the client public key, the listen port and the tunnel IP. It prints `READY` once
   `ListenTCP(:7)`, `ListenUDP(:7)` and the `:53` UDP and TCP listeners are up.
2. Workflow matrix `[macos-26, windows-2025]`, with labels pinned:
   - setup-go, then build the peer;
   - on Windows only, add the firewall rule;
   - start the peer in the background and wait for `READY` with a 20 s timeout;
   - run the Rust interop test against `127.0.0.1:51820`;
   - kill the peer in an `always()` step.
3. Generate keys per run with the peer binary (`wgtypes`, or Curve25519 from the Go stdlib), not
   with `wg genkey`, so there is no dependency on wireguard-tools.
4. Assert a TCP echo round trip, a UDP echo, a DNS A answer, and a handshake visible through the
   peer's IPC `get=1`, where `last_handshake_time_sec` is non-zero.

**Stop condition.** Give each test step `timeout-minutes: 5` and do not retry in the workflow. If
the job fails on more than 2 of 20 consecutive main-branch runs, quarantine it as
`continue-on-error` and investigate; do not add retries. For the native-peer spike (option 2), stop
after one day of effort or 3 failed runner attempts per OS, whichever comes first. Then record it
as infeasible and keep netstack as the only peer.

## Limitations

- I did not run anything on hosted runners. Every native-peer feasibility claim is inferred from
  docs and still needs a spike.
- Not checked: wireproxy's code (its WireGuard library), onetun's release dates, the Windows WFP
  loopback exemption, and whether wireguard-nt accepts UDP from 127.0.0.1.

## Unresolved questions

- Is a Go toolchain in CI acceptable for this Rust project, or must the peer be a prebuilt binary?
- Must the DNS checks on macOS and Windows reproduce the full M1 semantics (per-peer answers,
  TC to TCP fallback), or is one A record enough?
