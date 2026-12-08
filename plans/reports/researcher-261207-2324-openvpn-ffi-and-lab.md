# OpenVPN for M2: FFI candidates, licensing, no-TUN packet I/O, Docker lab

Date: 2026-12-07. Sources were read on that date from shallow clones of `OpenVPN/openvpn3` (HEAD `285291a`, 2026-12-03) and `OpenVPN/openvpn` (HEAD `f3d1564`, 2026-12-06, version 2.8_git), plus the GitHub, crates.io, Debian and Alpine package APIs. Any claim not checked against source is marked [UNVERIFIED].

## Bottom line

1. **Recommended for the M2 prototype: FFI to the OpenVPN 3 Core library, built with `OPENVPN_EXTERNAL_TUN_FACTORY` and used under its MPL-2.0 license option.** It is the only candidate that is both a library and able to hand decrypted IP packets to the host app on Linux, macOS and Windows. Its license is not AGPL-only: since 2024-09-19 it has been `MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception`. MPL-2.0 is file-level copyleft, so it is compatible with an `MIT OR Apache-2.0` crate. However, it is not on the current cargo-deny allow list, and neither is asio's BSL-1.0. Adding them needs a user decision.
2. **Fallback, and a useful test oracle: run a stock `openvpn` 2.7+ binary as a separate process with `--dev-node unix:<helper>`.** This hands IP packets over an `AF_UNIX SOCK_DGRAM` socketpair without root and without a TUN device. No GPL code is linked into our binary. Limits: POSIX only (not Windows), it needs OpenVPN 2.7.0 or newer (released 2026-02-11), and 2.6 does not have this mode.
3. **Rust-native: long-term option only.** No maintained pure-Rust OpenVPN client exists. Writing one means building the reliability layer, TLS-in-control-channel, key-method 2, tls-auth/tls-crypt/tls-crypt-v2, push/pull handling and the data channel ourselves. That is the most work and the highest security-review cost. Re-evaluate after the FFI prototype has pinned down the protocol surface.

**Do not use:** OpenVPN 2.x as a library (it is GPL-2.0 and not a library) or `ooni/minivpn` (Go, GPL-3.0).

## 1. Candidates

### 1.1 OpenVPN 3 Core (github.com/OpenVPN/openvpn3)

**License (verified):**
- `LICENSE.md` says: "distributed under AGPL-3.0 or MPL-2.0, with a special permission to link against OpenSSL when using AGPLv3". The repo ships `LICENSES/AGPL-3.0-only.txt`, `LICENSES/MPL-2.0.txt` and `LICENSES/openvpn3-openssl-exception.txt`.
- History: commit `c42bea7` (2024-09-19) is titled "Change license of Core library to MPL-2.0 + AGPLv3". Before that the project was AGPLv3, then GPLv3 from 2017-03, then back to AGPLv3 from 2017-12 (`git log` of `COPYRIGHT.AGPLV3`).
- `CLA.md` (v1.3) refers to "AGPLv3 or MPLv2" with the OpenSSL permission.
- SPDX tally over `*.hpp/*.cpp/*.h/*.c`:
  - 607 files are `MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception`.
  - 5 files also add `OR GPL-2.0-only WITH openvpn-openssl-exception`.
  - `openvpn/dco/ovpn_dco_linux.h` is `(GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause`. It is a kernel UAPI header and is only needed for DCO.
  - `openvpn/common/getopt.hpp` is `BSD-4-Clause-UC` and is used only by `test/ovpncli/cli.cpp` and the mac agent.
- Outliers that need an audit item:
  - `openvpn/common/optional_ref.hpp` has an AGPL-only header text. No file includes it.
  - `ws/httpvpn.hpp`, `tun/win/client/wintun.hpp` and `linux/procfs.hpp` have no license header.
  - Before shipping, check that the built object set contains none of these.

**Build dependencies (verified, README.md and vcpkg.json):**
- C++17 [UNVERIFIED: standard level not checked], CMake and Ninja.
- Libraries: asio (BSL-1.0), fmt (MIT), jsoncpp, lz4 (BSD-2-Clause), xxhash (BSD-2-Clause).
- TLS: OpenSSL (Apache-2.0 for 3.x) or mbedTLS (`-DUSE_MBEDTLS=ON`; `Apache-2.0 OR GPL-2.0-or-later`).
- Plus libcap on Linux.
- Platforms: macOS builds via Homebrew. Windows builds via vcpkg presets (`win-amd64-release`) or MinGW (`mingw-x64-release`).
- Latest tag: `release/3.11.8`.

**Packet I/O without a TUN (verified):**
- `openvpn/client/cliopt.hpp:384-401`: when `OPENVPN_EXTERNAL_TUN_FACTORY` is defined, the core calls `config.extern_tun_factory->new_tun_factory(tunconf, opt)` instead of creating an OS tun.
- `ClientAPI::OpenVPNClient` inherits `ExternalTun::Factory` (`client/ovpncli.hpp:618`).
- The host implements `TunClientFactory::new_tun_client_obj(io_context, TunClientParent&, TransportClient*)` and `TunClient` (`openvpn/tun/client/tunbase.hpp`).
- Outbound direction (core to host): the core calls `TunClient::tun_send(BufferAllocated&)` with each decrypted IP packet. This is our "push into the packet channel" point.
- Inbound direction (host to core): the host calls `TunClientParent::tun_recv(buf)` to inject a packet for encryption.
- The host also calls `tun_connected()`, `tun_error()` and similar lifecycle methods.
- `tun_start(const OptionList&, ...)` receives the pushed options (ifconfig, routes, DNS), which map to `TunnelConfig`.
- Alternative interface `TunBuilderBase` (`tun/builder/base.hpp`):
  - It is enabled by default only on Android and iOS (`client/ovpncli.cpp:74`).
  - `tun_builder_establish()` returns an fd that the core reads with `posix::stream_descriptor::async_read_some` (`tun/builder/client.hpp:59`, `tun/tunio.hpp:254`).
  - Handing back one end of a `socketpair(AF_UNIX, SOCK_DGRAM)` would likely work on POSIX [UNVERIFIED], but not on Windows. The external tun factory is the cleaner, portable hook.
- Existing Rust binding: crates.io `openvpn-connect` / `openvpn-connect-sys` 0.1.2 (MPL-2.0) exposes this as an `external-tun` feature.

**Threading (verified from `client/ovpncli.hpp:629-742`):**
- `connect()` blocks the calling thread and runs the asio `io_context`. All callbacks arrive on that thread.
- `stop()`, `pause()`, `resume()`, `reconnect()` and stats calls "may be called asynchronously from a different thread".
- Implication: each session needs one dedicated OS thread (`spawn_blocking` or `std::thread`).
  - `tun_send` runs on the io thread. It must `try_send` into the bounded channel and drop the packet when the channel is full, which fits ADR 0004.
  - Injecting packets from Rust must be posted onto that `io_context` (`asio::post`), because `TunClient` uses `thread_unsafe_refcount`.
- Several sessions in one process [UNVERIFIED]: the code has `bigmutex.hpp` and `init_process()` globals. Overlapping-session support must be tested.

**Server:** the README says "OpenVPN 3 does not currently implement server functionality". This does not matter for us; the lab server is OpenVPN 2.6.

**Third-party binding `openvpn-connect` (crates.io, publisher `richerfu`):**
- First published 2026-07-31; 3 versions, about 1.1k downloads; no repository URL in the crate metadata.
- It builds Core 3.11.7 and asio from source with a "compatibility patch".
- It replaces OpenSSL with rustls plus RustCrypto backends for TLS and the data-channel crypto.
- It has an `external-tun` feature and a Tokio API.
- Assessment:
  - It is useful as a reference design (bridge.cpp, the vtable and exception boundary).
  - It is a poor dependency: single maintainer, no visible source repository, a patched core, and a non-upstream crypto backend that OpenVPN does not test.
  - Treat it as code to read, not code to depend on.

### 1.2 OpenVPN 2.x (github.com/OpenVPN/openvpn)

**License (verified, `COPYING`):**
- GPL-2.0, with a special exception for linking with OpenSSL.
- It also has an "Apache2 linking exception": OpenVPN may be linked to Apache-2.0 libraries without relicensing them. That permits GPL OpenVPN to use Apache code. It does not let non-GPL code link to OpenVPN.

**It is a daemon, not a library.** It has no embeddable API. Linking it into our process would make the combined binary GPL-2.0, so the only realistic use is a separate process.

**Running without a TUN:**
- `--dev null`: `DRIVER_NULL` (`src/openvpn/tun.c:75`). It skips ifconfig and route setup (`tun.c:1677`) and carries no traffic to anyone, so it is useless as packet I/O.
- `--dev-node unix:<program>` (2.7.0+; `src/openvpn/tun_afunix.c`; man page `doc/man-sections/vpn-network-options.rst:124-131`; `Changes.md` 2.7 entry):
  - OpenVPN creates `socketpair(AF_UNIX, SOCK_DGRAM)` with 64 KiB buffers.
  - It execs `<program>` with `TUNTAP_SOCKET_FD`, `TUNTAP_DEV_TYPE`, `TUNTAP_MTU` and optionally `ifconfig_gateway` / `TUNTAP_LLADDR` set. The inherited env presumably includes `ifconfig_local` and similar [UNVERIFIED].
  - It sets the device name to `internal:af_unix` and skips ifconfig and routes.
  - One datagram carries one IP packet.
  - Changelog: it can run "without requiring any elevated permission".
  - It does not exist on Windows (`#ifndef WIN32`: "socketpair() and SOCK_DGRAM are missing").
  - It is absent from 2.6 (`tun_afunix.c` returns 404 at tag `v2.6.23`, 200 at `v2.7.0`).
- How we would use it:
  - Our app spawns `openvpn --client --dev tun --dev-node unix:/path/vpnrs-ovpn-bridge ...`.
  - The tiny bridge helper connects back to the app over a unix socket and passes the fd with `SCM_RIGHTS`, or relays datagrams. The app then reads and writes packets directly.
  - Control and events can come through `--management` over a unix socket.
  - Reference consumer: `OpenVPN/lwipovpn`, an lwIP-based emulator with a TCP echo app on port 7. Its license is non-SPDX ("Other"), which is irrelevant if we only spawn it.
- Distribution: we cannot install openvpn 2.7 for users silently.
  - Debian trixie ships 2.6.14; 2.7.10 is only in trixie-backports, forky and sid.
  - Alpine 3.22 and 3.23 ship 2.6.23; edge ships 2.7.10.
  - macOS Homebrew version: [UNVERIFIED].
- `--management` and the Android `ENABLE_MANAGEMENT` fd-passing path: the Android tun-fd handoff is a build-time `TARGET_ANDROID` feature [UNVERIFIED; not traced]. It is not usable on desktop.

### 1.3 Other embeddable options

- `ooni/minivpn`: Go userspace client with a netstack, GPL-3.0, last push 2024-10. The license and language exclude it.
- crates.io (search on 2026-12-07): `openvpn-plugin` (server plugins), `openvpn-parser` (2021, parser only), `openvpn-management` (2019) and `ovpnfile` (config parser, 2017). None is a client. This matches `docs/research/protocol-landscape.md`.
- `openvpn3-linux` is a D-Bus daemon around Core. It is not a library and was not evaluated further.

## 2. License compatibility

| Option | License we would distribute | Compatible with `MIT OR Apache-2.0` crate? | cargo-deny today | Obligation on downstream users |
|---|---|---|---|---|
| openvpn3 Core under MPL-2.0 (linked) | MPL-2.0 for Core files; BSL-1.0 asio; MIT/BSD deps; OpenSSL 3 Apache-2.0 | Yes. MPL-2.0 §3.3 allows a Larger Work "under terms of Your choice". | Fails: MPL-2.0 and BSL-1.0 are not on the allow list | Provide (or point to) the source of the MPL files we ship. Modifications to MPL files stay MPL. Our Rust code stays MIT/Apache. |
| openvpn3 Core under AGPL-3.0 (linked) | AGPL-3.0 | No. The combined binary becomes AGPL; downstream users must ship full corresponding source, and network users of modified versions are owed source. | Fails | Every app embedding our crate would become AGPL. Unacceptable. |
| openvpn 2.x linked | GPL-2.0 | No. The combined work is GPL-2.0. | Fails | Same as above. Impractical anyway: it is not a library. |
| openvpn 2.7 as a separate process (not bundled) | Nothing of OpenVPN's | Yes. Separate programs talking over sockets and exec are generally "mere aggregation" (FSF GPL FAQ, `gnu.org/licenses/gpl-faq.html#MereAggregation`) [UNVERIFIED legal reading, not legal advice]. | Not visible to cargo-deny | None, unless we bundle the binary. Bundling means GPL-2.0 source-offer duties for that binary only. |

**cargo-deny mechanics:**
- cargo-deny only sees crate `license` fields. A `-sys` crate that vendors C++ must declare an honest expression, e.g. `(MIT OR Apache-2.0) AND MPL-2.0 AND BSL-1.0` (plus `BSD-2-Clause` if lz4 or xxhash are vendored).
- Add a crate-scoped `[[licenses.exceptions]]` for MPL-2.0 and BSL-1.0 rather than widening the global allow list.
- This changes the deny.toml policy, which is a user decision.
- Prefer linking system OpenSSL 3 or mbedTLS (Apache-2.0 option) and lz4 over vendoring them.

## 3. Trade-off matrix (rank order)

| | 1. openvpn3 FFI (external tun) | 2. openvpn 2.7 subprocess (`unix:`) | 3. Rust-native |
|---|---|---|---|
| No-TUN packet I/O | Yes, all three OSes (in-process hook) | Linux/macOS only | Yes |
| Fits ADR 0004 | Good: the driver is a thread; `tun_send` feeds the channel | OK: the driver owns the child process and the socket | Best |
| Build complexity | High: C++17, CMake, asio, OpenSSL/mbedTLS, cxx/bindgen shim, Windows via vcpkg | Low for us; users must install openvpn ≥2.7 | Low build, very high implementation effort |
| License fit | MPL-2.0 (deny.toml exception needed) | Clean (not linked) | Clean |
| Maturity | High: powers OpenVPN Connect on all platforms [UNVERIFIED as stated by the README "Connect clients for iOS, Android, Linux, Windows, and Mac OS X"] | High; the `unix:` mode is new (2.7, Feb 2026) and aimed at testing | None yet |
| Adoption risk | C++ memory-safety surface in-process; relicensing history (AGPL→GPL→AGPL→MPL+AGPL) | Version skew on hosts; process lifecycle and orphan handling; no Windows | Large security-review burden |
| Multi-session | Thread per session; global init needs testing [UNVERIFIED] | One process per session | Native |

## 4. Docker lab (OpenVPN 2.6 server, no third-party images)

**Image:**
- Pin `alpine:3.23`, which ships `openvpn 2.6.23-r1`. Existing fixtures already use `alpine:3`.
- Alternative: `debian:trixie-slim` with `openvpn 2.6.14-1+deb13u3`.
- Build on the VM, or install at container start the way the WireGuard fixtures do: `apk add --no-cache openvpn openssl socat`.
- Generate the PKI with plain `openssl` on the runner, not easy-rsa (trixie ships easy-rsa 3.2.2), so the script stays dependency-light and reproducible. Use throwaway ECDSA P-256 certs, regenerated per run under `target/interop-m2/<run>/pki`:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=vpnrs-test-ca -keyout ca.key -out ca.crt
for n in server client; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=vpnrs-$n \
    -keyout $n.key -out $n.csr
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=%s\n' \
    "$([ $n = server ] && echo serverAuth || echo clientAuth)" > $n.ext
  openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
    -extfile $n.ext -out $n.crt
done
```

The server's `remote-cert-tls client` check and the client's `remote-cert-tls server` check rely on these EKUs (OpenVPN man page) [UNVERIFIED that the minimal KU above passes the 2.6 check; add `keyAgreement` if it fails].

**Verified OpenVPN 2.6 defaults (`Changes.md` 2.6 section and `options.c` at `v2.6.23:3507-3534,3666-3670`):**
- `data-ciphers` defaults to `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` when the crypto library supports ChaCha, and to `AES-256-GCM:AES-128-GCM` otherwise.
- `--cipher` is no longer appended to data-ciphers.
- `tls-version-min` defaults to 1.2.
- "Compression no longer enabled by default": `--allow-compression` defaults to `no` (`COMP_F_ALLOW_NOCOMP_ONLY`), and since 2.6.2 a client refuses contradicting pushed compression settings.
- Leave out `compress` and `comp-lzo` entirely.

**`server.conf` sketch:**

```
port 1194
proto udp
dev tun
topology subnet
server 10.208.0.0 255.255.255.0      # expands to mode server, tls-server, pushes topology
ca   /etc/openvpn/pki/ca.crt
cert /etc/openvpn/pki/server.crt
key  /etc/openvpn/pki/server.key
dh none                               # ECDHE only (tls-options.rst:186)
tls-version-min 1.2
data-ciphers AES-256-GCM:CHACHA20-POLY1305
remote-cert-tls client
push "dhcp-option DNS 10.208.0.1"
keepalive 10 60
explicit-exit-notify 1
verb 3
```

`server` expansion, verified in `server-options.rst`: it pushes `topology`, and in subnet mode it sets the server to `.1` (10.208.0.1). Choose a subnet that does not collide with the VM's docker networks; `up.sh` already checks for this. `tls-crypt` can be added in a second step once the bare handshake works.

**Run and echo service:**

```sh
docker run -d --name vpnrs-m2-$RUN-ovpn --label vpnrs.m2=1 --label vpnrs.m2.run=$RUN \
  --network vpnrs-m2-$RUN-net --cap-add NET_ADMIN --device /dev/net/tun \
  -p $VM_IP:$PORT:1194/udp -v $DIR:/etc/openvpn:ro alpine:3.23 sh -c '
    apk add --no-cache openvpn socat >/dev/null &&
    openvpn --config /etc/openvpn/server.conf --daemon --log /tmp/ovpn.log &&
    until ip -4 addr show tun0 | grep -q 10.208.0.1; do sleep 0.2; done &&
    exec socat TCP-LISTEN:7,bind=10.208.0.1,reuseaddr,fork EXEC:cat'
```

- The server needs `NET_ADMIN` and `/dev/net/tun` because the server side uses a real TUN. The client does not.
- No IP forwarding or NAT is needed: the echo service binds to the server's own tunnel address.
- DNS for the tunnel can reuse `scripts/interop/m1-dns-peer.py` bound to 10.208.0.1 if the prototype tests DNS; it is not needed for the handshake-plus-echo exit criterion.
- Follow the M1 ownership pattern: run-labelled networks and containers, and teardown only by label.

**Client acceptance check:**
- The Rust prototype connects to `$VM_IP:$PORT`.
- It receives pushed `ifconfig 10.208.0.2 255.255.255.0` (subnet topology), the route and the DNS option.
- It opens a smoltcp TCP socket to 10.208.0.1:7 and gets its bytes echoed back.
- `host-snapshot.sh` shows the host is unchanged.
- Oracle: the same server can first be checked with stock `openvpn` 2.7 plus `--dev-node unix:lwipovpn` (no root) to separate server problems from FFI problems.

## Limitations

- Nothing was built or run. The external-tun path, multi-session safety in openvpn3, and the AF_UNIX helper flow are all unproven until the prototype runs.
- License conclusions come from the license texts and the FSF FAQ. They are not legal advice, and no lawyer reviewed them.
- Windows build cost for openvpn3 (vcpkg plus MSVC in CI) was not measured.
- `openvpn-connect` was only listed and its README read. Its source and patches were not audited.

## Unresolved questions

1. Does the user accept MPL-2.0 and BSL-1.0 as crate-scoped cargo-deny exceptions? This decides whether option 1 is allowed at all.
2. Is a C++ toolchain acceptable in the default build, or must OpenVPN sit behind a non-default cargo feature?
3. Is Windows support for OpenVPN required in M2/M5? If not, the subprocess route (option 2) becomes competitive.
4. Should the prototype write its own thin `cxx` bridge, or temporarily use `openvpn-connect` to save time, accepting its supply-chain risk?

Status: DONE_WITH_CONCERNS
Summary: OpenVPN 3 Core is dual MPL-2.0/AGPL-3.0 and exposes an external TUN factory that gives decrypted packets to the host app; via FFI it is the recommended prototype path, but it needs a cargo-deny exception for MPL-2.0 and BSL-1.0 (asio). OpenVPN 2.7+ `--dev-node unix:` is a license-clean, root-free subprocess fallback for Linux and macOS only, and 2.6 lacks it; the lab sketch uses Alpine 3.23's openvpn 2.6.23 with openssl-generated certificates.
