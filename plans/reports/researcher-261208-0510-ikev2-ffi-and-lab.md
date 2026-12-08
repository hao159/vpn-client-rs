# IKEv2/IPsec for M3: non-Rust-native options, NAT-T on one published port, strongSwan Docker lab

Date: 2026-12-08. Sources were read on that date: strongSwan source at tags `5.9.14`, `6.0.1` and `6.1.0` (raw files on GitHub), the strongSwan documentation (docs.strongswan.org, "latest" = 6.2), RFC 7296, the Alpine `aports` and Debian `salsa` packaging, Docker Hub, crates.io (including the downloaded `strongswan-sys` 0.1.0 crate), and vendor documentation for Windows and Apple. Nothing was run against the lab VM. Claims not checked against source or documentation are marked `[UNVERIFIED]`. License readings are not legal advice.

## Bottom line

1. **No non-Rust-native option fits Mode A under the current license policy.** The only one that can technically hand decrypted IP packets to our process without TUN or root is embedding strongSwan's `libcharon` with its userspace ESP library `libipsec` (the strongSwan Android app does exactly this through packet callbacks). It is GPL-2.0-or-later, and strongSwan's own `LICENSE` states that linking makes a combined work covered by the GPL. That is banned by `deny.toml`. Every other option (strongSwan or libreswan as a separate daemon, Linux XFRM, Windows RAS, Apple Personal VPN) puts packets into the OS stack and needs privileges. The M3 ADR should therefore compare a Rust-native engine against these documented dead ends, as ADR 0006 did for OpenVPN.
2. **NAT-T needs only one published UDP port.** RFC 7296 §2.23 allows an initiator to use port 4500 "even at the beginning of IKE". strongSwan decides whether a Non-ESP marker is present purely by port: when neither side uses port 500, it expects and sends the 4-byte zero marker, on any port. Publish only the container's `4500/udp` on a Docker-assigned host port and send every IKE message and every ESP packet there. Docker's DNAT makes the responder's NAT-detection hash mismatch, so strongSwan treats itself as "behind NAT" and UDP-encapsulates ESP; `encap = yes` forces the same result regardless.
3. **Lab ranking:** (1) `debian:trixie-slim` with the Debian strongSwan **6.0.1-6+deb13u7** packages, using kernel XFRM inside the container's network namespace, with a `kernel-libipsec` (TUN) variant as fallback. (2) `alpine:3.23` with **strongswan 5.9.14-r3**, which is consistent with the M2 base image but offers XFRM only and an older 5.9 branch. (3) `strongx509/strongswan:6.1.0` pinned by digest, which is the newest build but also XFRM only, behind a mutable tag. All three support known-answer capture without a rebuild, because `ike = 4` and `chd = 4` logging dumps the IKE SK_* keys and the ESP keys.

## 1. Alternatives to a Rust-native engine

### 1.1 Evaluation matrix

| Option | License (reading of text) | Decrypted IP packets to our process, no TUN, no root? | Platforms | Toolchain cost | Mode A |
|---|---|---|---|---|---|
| Embed `libcharon` + `libipsec` (strongSwan) | GPL-2.0-or-later with an OpenSSL linking exception. A commercial non-GPL license from secunet exists for most components. | **Yes, technically.** `libipsec`'s processor has `register_inbound` (plaintext out) and `queue_outbound` (plaintext in). | Linux, macOS, Android; Windows `[UNVERIFIED]` | C, autotools, OpenSSL, many plugins; process-global daemon state | Blocked by license |
| `strongswan-sys` / `strongswan` crates, `charon` feature | `GPL-2.0-or-later` (crate metadata) | Same engine. It takes a caller-owned "TUN fd" (`HSS_TUN_FD`); passing a socketpair end instead is plausible `[UNVERIFIED]`, but not on Windows. | Linux, Android, Apple targets in `build.rs` | build.rs, libclang/bindgen, vendored strongSwan 6.1.0 and OpenSSL | Blocked by license |
| strongSwan as a separate process (`charon`, `charon-cmd`, driven over vici) | GPL program, aggregated rather than linked `[UNVERIFIED legal reading]` | **No.** The data plane is kernel XFRM (CAP_NET_ADMIN) or `kernel-libipsec`, which creates a TUN device. No built-in socket or packet-pipe mode exists; one would need a custom GPL plugin. | Linux, macOS; Windows service `[UNVERIFIED]` | Ship and update a second binary per OS | No |
| vici control protocol | `libvici.h` is MIT. `libvici.c` is GPL because it links `libstrongswan`. | Control plane only, so it does not address the data plane | Any | Small | Not applicable |
| libreswan | GPLv2 (bulk); some parts carry other licenses | **No.** KLIPS was removed in 4.0, so the data plane is Linux XFRM only. | Linux, BSD | C daemon | No |
| Linux XFRM directly (`netlink-packet-xfrm`, `xfrmnetlink`) | Crate-dependent | **No.** It needs CAP_NET_ADMIN and installs host-wide SAs and policies. | Linux | Low | No |
| Windows RAS IKEv2 (`Add-VpnConnection -TunnelType Ikev2`, `rasdial`) | OS component | **No.** The OS creates a system VPN interface and routes; the app never sees packets. A per-user phonebook entry works without `-AllUserConnection`, but the tunnel is still system-wide. | Windows | Low | No |
| Apple `NEVPNManager` + `NEVPNProtocolIKEv2` (Personal VPN) | OS component; needs the Personal VPN entitlement `[UNVERIFIED entitlement name]` | **No.** The system runs the tunnel. `NEPacketTunnelProvider` would give us packets, but then we implement IKEv2 ourselves, and it is a system tunnel. | macOS, iOS | Signing and entitlements | No |

### 1.2 Evidence

- **strongSwan license.** `LICENSE` (tag 6.1.0) grants GPL "version 2 ... or (at your option) any later version" and states: "Linking strongSwan statically or dynamically with other modules is making a combined work based on strongSwan. Thus, the terms and conditions of the GNU General Public License cover the whole combination." `src/libipsec/esp_packet.c` carries the same GPL-2.0-or-later header and "Copyright (C) secunet Security Networks AG".
  - Commercial licensing: secunet acquired the rights in 2022 and offers "non-GPL licensing (dual licensing) for most components" (https://strongswan.org/blog/2022/06/30/secunet-acquires-rights-to-strongswan-source-code.html).
  - The GPL-only component list (https://docs.strongswan.org/docs/latest/devs/contributions.html, "Commercial License") does not include `libipsec`, `kernel-libipsec` or `vici`, but it does include the legacy `gmp` and `sha2` plugins.
  - A commercial license is a business decision. It would also not carry over to downstream users of an MIT/Apache crate, so it does not fit an open-source library `[UNVERIFIED legal reading]`.
- **Packet callbacks.** `src/libipsec/ipsec_processor.h` (6.1.0) provides `queue_outbound(ip_packet_t*)` ("Queue an outbound plaintext IP packet"), `register_inbound(cb)` ("deliver inbound plaintext packets") and `register_outbound(cb)` ("send outbound ESP packets"). The Android bridge (`src/frontends/android/app/src/main/jni/libandroidbridge/backend/android_service.c:356-357`) registers `deliver_plain` and `send_esp` and writes plaintext to the VpnService fd. This proves the engine can run without an OS IPsec stack.
- **kernel-libipsec** (https://docs.strongswan.org/docs/latest/plugins/kernel-libipsec.html): it "works entirely in userland, using TUN devices", it "enforces UDP encapsulation (NAT-T)", and it is "not recommended to be used on security gateways". As shipped it always needs a TUN device, so it fails Mode A.
- **`strongswan-sys` 0.1.0** (crates.io, published 2026-09-14, 54 downloads). The license is `GPL-2.0-or-later`; the repository URL `github.com/networks-rs/strongswan-rs` returned 404 on 2026-12-08. The README says the `charon` feature "adds an in-process IKE daemon for mobile VPN services that own the system TUN interface", and `HSS_TUN_FD` "Supplies a caller-owned TUN file descriptor to `kernel-libipsec`". It is a single-maintainer crate with no reachable source repository. Treat it as a reading aid, not a dependency (same verdict as `openvpn-connect` in the M2 report).
- **libreswan.** The v4.0 changelog states "Support for KLIPS completely removed", and the README states "the bulk of libreswan is licensed under the GNU General Public License version 2" (https://libreswan.org/wiki/FAQ, https://sources.debian.org/src/libreswan/5.2-2.3/CHANGES).
- **Windows.** `Add-VpnConnection` "adds a VPN connection ... to the Connection Manager phone book". `-AllUserConnection` "adds the VPN connection to the global phone book entries", and `-TunnelType` accepts `Ikev2` (https://learn.microsoft.com/en-us/powershell/module/vpnclient/add-vpnconnection). The page describes no packet API.
- **Apple.** `NEVPNManager`: "An object to create and manage a Personal VPN configuration ... on iOS and macOS"; `NEVPNProtocol`: "Settings common to both IKEv2 and IPsec VPN configurations" (developer.apple.com documentation JSON for `nevpnmanager`). That the app receives no packets is `[UNVERIFIED]` from this page and rests on the general documented split between Personal VPN and `NEPacketTunnelProvider`.
- **Rust crates found in passing.** `ryke` 0.3.0 (MIT, "A clean-room IKEv2 / IKE implementation in Rust", 132 downloads, 2026-07) and `ipsec-parser` 0.7.0 (MIT/Apache-2.0, parser only, last release 2021). They belong to the Rust-native research and were not evaluated here.

### 1.3 Ranking for the M3 ADR

1. **Rust-native engine** (separate research). It is the only path that satisfies Mode A, the license policy and all three OSes.
2. **Embedding libcharon + libipsec.** Technically proven, but it requires either relicensing the project under the GPL or buying a commercial license. Both are user decisions and conflict with the published `MIT OR Apache-2.0` crate. It also brings C build cost on three OSes and process-global daemon state (one charon per process).
3. **strongSwan as a sidecar process plus a custom GPL packet-bridge plugin.** This is the analogue of OpenVPN 2.7's `--dev-node unix:`, but we would write and maintain a C GPL plugin and ship charon per OS. It has a weak Windows story.
4. **OS-native IKEv2 and libreswan.** They do not deliver packets to the process, so they are not Mode A at all. Record them only as rejected alternatives.

## 2. strongSwan lab design

### 2.1 Image and version pin

| Candidate | strongSwan | Data planes available | Key capture | Notes |
|---|---|---|---|---|
| **`debian:trixie-slim` + apt (recommended)** | 6.0.1-6+deb13u7 (trixie) | kernel-netlink (XFRM), and `kernel-libipsec` in `libcharon-extra-plugins` | `ike 4` / `chd 4` logs; `save-keys` not built | Already the M2 fallback image. Packages: `strongswan-charon`, `strongswan-swanctl`, `libcharon-extra-plugins`, `socat`, `iproute2`. Pin the image by digest and record `dpkg -s strongswan-charon` in the state file. |
| `alpine:3.23` + apk | 5.9.14-r3 | kernel-netlink only (`--enable-kernel-libipsec` is absent from the APKBUILD) | Logs only | Same base as M2. Alpine stayed on 5.9.14 in 3.22 and 3.23; edge has 6.1.0. |
| `strongx509/strongswan:6.1.0` | 6.1.0 (Ubuntu 26.04 base) | kernel-netlink only | Logs only | Built by a strongSwan maintainer; 81k pulls; tags `6.1.0` and `6.0.6`. The tag is mutable, so pin the digest. Its `--disable-defaults` plugin list is narrow (no `kernel-libipsec`, no `save-keys`). |

Sources: Alpine `main/strongswan/APKBUILD` on `3.23-stable` (`pkgver=5.9.14`, `pkgrel=3`, configure flags), Debian `debian/rules` at tag `debian/6.0.1-6+deb13u7` (`--enable-kernel-libipsec`), `debian/libcharon-extra-plugins.install` (ships `libstrongswan-kernel-libipsec.so`), `sources.debian.org/api/src/strongswan/` (trixie = 6.0.1-6+deb13u7, forky = 6.1.0-2), and `github.com/strongX509/docker` `strongswan/Dockerfile` (commit `71b4a2d`, 2026-09-27).

The `save-keys` plugin writes IKE and ESP keys in Wireshark format but requires `--enable-save-keys` at build time, and none of the three images enables it (https://docs.strongswan.org/docs/latest/plugins/save-keys.html). Building strongSwan from source per run is unnecessary, because the logs already contain the keys (§2.4).

### 2.2 Data plane inside the container

- **Kernel XFRM (primary).** XFRM state and policies are per network namespace, so the SAs live only in the server container's namespace `[UNVERIFIED: per-netns XFRM was not re-checked in kernel source]`. The container needs `--cap-add NET_ADMIN`; Docker's default set already includes `NET_BIND_SERVICE` and `NET_RAW`. It needs the `xfrm_user` and `esp4` modules plus AEAD crypto on the VM kernel, which kernel autoload normally pulls in `[UNVERIFIED]`. `af_key` is only for the `kernel-pfkey` backend and is not needed with `kernel-netlink`. Precedent: hwdsl2/docker-ipsec-vpn-server runs its libreswan/XFRM server without privileged mode by adding capabilities and sysctls only (https://github.com/hwdsl2/docker-ipsec-vpn-server/blob/master/docs/advanced-usage.md, "Run without privileged mode"). M1 already relies on the VM's `wireguard` kernel module, so loading a module on the VM is not a new class of change.
- **kernel-libipsec (fallback variant).** It uses `--device /dev/net/tun` plus `NET_ADMIN`, exactly as M2 does, and leaves the VM kernel's IPsec modules untouched. It forces UDP encapsulation, which suits this lab. Enable it in `strongswan.conf` with `charon.plugins.kernel-libipsec.load = yes`; whether Debian loads it by default is `[UNVERIFIED]`. The plugin page asks for `rp_filter=2` in host-to-host setups, which is a namespaced sysctl Docker allows (`--sysctl net.ipv4.conf.all.rp_filter=2`).

Recommendation: start with XFRM and a read-only preflight. Use `vm "grep -E '^(xfrm_user|esp4) ' /proc/modules"`, and run a throwaway labelled container that executes `ip xfrm state` to prove XFRM netlink works. If the preflight fails, select the libipsec variant through an environment switch (`VPNRS_M3_DATAPLANE=xfrm|libipsec`) rather than loading modules by hand.

### 2.3 Responder configuration

Tunnel subnet `10.209.0.0/24`. This avoids M1's `10.99.0.0/24` and M2's `10.208.0.0/24`. The server's inner address is `10.209.0.1`, added to `lo` inside the container. Each client gets a one-address pool, which mirrors M2's `ccd` pinning.

```
# /etc/swanctl/swanctl.conf (sketch; names and IDs illustrative)
connections {
  proto-cert {
    version = 2
    proposals = default            # client must offer a subset
    encap = yes                    # force ESP-in-UDP even if NAT-D matched
    send_cert = always             # client need not send CERTREQ
    pools = pool-proto
    local  { auth = pubkey  certs = server.crt  id = vpnrs-m3-server }
    remote { auth = pubkey  id = vpnrs-proto }
    children { net { local_ts = 10.209.0.1/32  esp_proposals = default } }
  }
  proto-psk {
    version = 2
    proposals = default
    encap = yes
    pools = pool-proto-psk
    local  { auth = psk  id = vpnrs-m3-server-psk }
    remote { auth = psk  id = vpnrs-proto-psk }
    children { net { local_ts = 10.209.0.1/32 } }
  }
  oracle { ... same as proto-cert with id = vpnrs-oracle, pools = pool-oracle ... }
}
pools {
  pool-proto     { addrs = 10.209.0.2-10.209.0.2  dns = 10.209.0.1 }
  pool-proto-psk { addrs = 10.209.0.4-10.209.0.4  dns = 10.209.0.1 }
  pool-oracle    { addrs = 10.209.0.3-10.209.0.3  dns = 10.209.0.1 }
}
secrets {
  ike-proto { id-1 = vpnrs-m3-server-psk  id-2 = vpnrs-proto-psk  secret = 0x<run-random> }
}
```

Each option is documented in https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html:

- `encap`: "To enforce UDP encapsulation of ESP packets, the IKE daemon can manipulate the NAT detection payloads".
- `pools` / `addrs`: "Pools must be unique and non-overlapping".
- `dns`: one of the pool attribute types (`dns, nbns, dhcp, netmask, server, subnet, ...`), sent as `INTERNAL_IP4_DNS`.
- `send_cert`: the default `ifasked` sends certificates "only if certificate requests have been received".
- `local_ts`: the default `dynamic` would select the outer address, which is why `10.209.0.1/32` is set explicitly.

Load the configuration with `swanctl --load-all` after starting `/usr/lib/ipsec/charon` (Debian path) or `/usr/libexec/ipsec/charon` (strongx509 image) in the background, with the vici socket inside the container.

Further details:

- Use distinct remote IDs per auth method, so peer-config selection never depends on the auth class.
- The certificates need a `subjectAltName` matching each `id` (strongSwan matches IDs against the SAN, not only the CN `[UNVERIFIED]`), so the M2 PKI generator must add `subjectAltName=DNS:<id>`.
- Keep the throwaway ECDSA P-256 PKI. Small certificates keep IKE_AUTH well under the path MTU, which avoids depending on IKE fragmentation (RFC 7383) `[UNVERIFIED size estimate]`.
- Whether strongSwan returns the `dns` attribute when the client did not request `INTERNAL_IP4_DNS` is `[UNVERIFIED]`. The client should request it.

**Default proposals in these versions.** IKE `default` is two proposals, one classic and one AEAD, containing "all algorithms supported by the loaded plugins" (https://docs.strongswan.org/docs/latest/config/proposals.html). ESP `default` in 5.9.14 and 6.0.1 (`src/libstrongswan/crypto/proposal/proposal.c`) is:

- AES-CBC-128/192/256 with HMAC-SHA2-256/384/512, HMAC-SHA1-96 and AES-XCBC;
- plus AES-GCM-16-128/192/256;
- both with no ESN and no key-exchange group.

From 6.0.2, the ESP defaults also include all key-exchange methods plus `none`, so this only matters on forky's 6.1.0 or the strongx509 image. Recommended client offer: IKE `aes256gcm16-prfsha256-x25519` (or `ecp256`), and ESP `aes256gcm16` with no ESN. Both fall inside every candidate's default set.

### 2.4 Logging and known-answer capture

```
charon {
  filelog {
    main { path = /var/log/charon.log  default = 1  ike = 2  cfg = 2  net = 2  knl = 2  flush_line = yes }
  }
}
# KAT variant only: ike = 4, chd = 4, enc = 3, net = 3
```

- Level 4 means "Also include sensitive material in dumps, e.g. keys" (https://docs.strongswan.org/docs/latest/config/logging.html).
- `src/libcharon/sa/ikev2/keymat_v2.c` (6.0.1 and 6.1.0) logs at `DBG4(DBG_IKE, ...)`: the "key exchange secret", "nonces", "SKEYSEED", "Sk_d", "Sk_ai/Sk_ar" (non-AEAD only), "Sk_ei/Sk_er" and "Sk_pi/Sk_pr". 5.9.14 logs the "shared Diffie Hellman secret" in place of the first two.
- The same file logs at `DBG4(DBG_CHD, ...)` the CHILD_SA "encryption initiator/responder key" and "integrity initiator/responder key" (lines 648-654 in 6.0.1). For AES-GCM, the ESP encryption key includes the 4-byte salt.
- `net 3` adds raw packet dumps, so SPIs, nonces and the KE payloads are recoverable for an offline prf+ vector.
- This is richer than M2's `verb 7` capture, which lacked EKM output.
- **Sanitizer gap.** strongSwan's `%B` dump prints **uppercase** hex pairs separated by spaces, 16 per line, plus an ASCII column (`src/libstrongswan/utils/utils/memory.c`, `hexdig_upper`). M2's `sanitize()` matches spaced pairs in lowercase only and unspaced runs of 32 or more, so it would leak these dumps. The M3 sanitizer must redact every line that follows a `%B` header (`... secret =>` / `... key =>`, with indented `   0: XX XX ...` lines), not rely on a hex regex. Keep the raw KAT log only in the restricted run directory, as M2 does.

### 2.5 Echo inside the tunnel

Inside the server container:

```
ip addr add 10.209.0.1/32 dev lo
socat TCP-LISTEN:7,bind=10.209.0.1,reuseaddr,fork EXEC:cat &
```

The kernel answers ICMP to `10.209.0.1` on its own. With XFRM, the reply's route lookup falls back to the container's default route, and the outbound policy (`10.209.0.1/32 <-> 10.209.0.x/32`) then encrypts it. With libipsec, strongSwan installs routes for the virtual IPs into table 220 via the TUN device `[UNVERIFIED for the responder side]`. A self-check like M2's (`socat - TCP:10.209.0.1:7` from inside the container) proves only the listener, not the tunnel.

## 3. NAT-T with one Docker-assigned port

- **RFC.** RFC 7296 §2.23: "An initiator can use port 4500 for both IKE and ESP, regardless of whether or not there is a NAT, even at the beginning of IKE." Further: "To tunnel IKE packets over UDP port 4500, the IKE header has four octets of zeros prepended ... the SPI cannot validly be zero, it is always possible to distinguish ESP and IKE messages." Also: IKE packets "MUST be accepted coming from any port and responses MUST be sent to the port from whence they came."
- **strongSwan receives IKE_SA_INIT on 4500.** `src/libcharon/network/receiver.c:510-533` (6.0.1): "if neither source nor destination port is 500 we assume an IKE packet with Non-ESP marker or an ESP packet". A leading `00 00 00 00` is stripped and the message parsed as IKE; anything else goes to the ESP callback. There is no exchange-type restriction, so IKE_SA_INIT is accepted on 4500. `sender.c:125-133` adds the marker under the same port rule.
- **The responder detects NAT.**
  - The initiator hashes the published `VM_IP:P` into `NAT_DETECTION_DESTINATION_IP`. The responder recomputes over `container_IP:4500`, so the hashes mismatch and `ike_natd.c` sets `COND_NAT_HERE` ("we are behind NAT"); responder-side NAT-D is built in `build_r`.
  - The initiator must send both NAT-D notifies. strongSwan enables NAT-T (`EXT_NATT`) only when `src_seen && dst_seen`, and computing them needs SHA-1.
  - With `encap = yes`, or with `kernel-libipsec` (`KERNEL_REQUIRE_UDP_ENCAPSULATION`), encapsulation is forced even if the hashes matched (`force_encap()`, `ike_natd.c:90-97`).
  - Because the responder is "behind NAT", it sends NAT keepalives (a single `0xFF` byte; `receiver.c:487` drops them on receipt; default interval 20 s `[UNVERIFIED default]`). Our engine must ignore them as well.
- **Port mapping.** IKE and ESP-in-UDP share one 5-tuple (runner `ip:port` <-> `VM_IP:P`), hence one conntrack entry and one DNAT translation. No `500/udp` and no protocol 50 is published. Because all ESP is UDP-encapsulated, Docker's iptables never sees raw ESP. Publish only `-p VM_IP::4500/udp`, following M2's `publish_spec`.
- **Initiator port rule (strongSwan oracle).** `ike_sa.c:float_ports()` (6.0.1, lines 1143-1158) switches the remote port to 4500 when *either* side's port is 500. An oracle with the default `local_port = 500` would float its destination from `P` to `4500` after IKE_SA_INIT and break, because the VM publishes `P`, not 4500. Set **`local_port = 4500`** and **`remote_port = <P>`** in the oracle's connection. Then neither side uses 500, the marker is used from the first packet, and nothing floats (derived from source; `[UNVERIFIED live]`). Our Rust engine should follow the same rule: send from an ephemeral port to `P`, include the marker on every IKE message, and never float.

## 4. Oracle and runner-side probe

- **Oracle.** Run a second run-labelled container from the same image on the run network, with `NET_ADMIN` (plus `/dev/net/tun` for the libipsec variant). Give it a swanctl connection with `remote_addrs = <VM_IP>`, `remote_port = <P>`, `local_port = 4500`, `encap = yes`, `vips = 0.0.0.0` and its own certificate, then run `swanctl --initiate --child net --timeout 20`. After that, `socat - TCP:10.209.0.1:7` with a run-scoped marker proves server, NAT-T, the DNAT hairpin and the inner echo, as M2's oracle does. The server log should show `IKE_SA ... established` and `CHILD_SA net{1} established` for `vpnrs-oracle`.
- **Probe.** A crafted IKE_SA_INIT to `VM_IP:P`, sent from a `python3 -I` UDP socket like M2's `cmd_probe`:
  - Datagram: Non-ESP marker `00000000`, then an IKE header (random SPIi, SPIr = 0, next payload SA (33), version `0x20`, exchange 34, flags `0x08` = initiator, message ID 0, total length).
  - SA payload: one proposal (protocol IKE, no SPI) with ENCR_AES_GCM_16 (20) and key length attribute 256, PRF_HMAC_SHA2_256 (5), and KE group 31 (Curve25519).
  - KE payload: group 31, followed by 32 random bytes (any 32 bytes form an X25519 public value).
  - Nonce payload: 32 random bytes.
  - About 144 bytes of IKE (28 header, 40 SA, 40 KE, 36 Nonce) plus the 4-byte marker.
  - Accept as success any reply that begins with the marker and has our SPIi, exchange 34 and the Response flag (`0x20`). This includes a full IKE_SA_INIT response, `INVALID_KE_PAYLOAD` (if the default proposal prefers another group), `NO_PROPOSAL_CHOSEN` or `COOKIE`. Each is an unauthenticated answer from charon and so proves the runner-to-VM path.
  - The probe leaves one half-open IKE_SA that charon drops after its half-open timeout `[UNVERIFIED value]`.
  - Treat "no reply" as a LAB BLOCKER, as M2 does.

## 5. Lab risks

| Risk | Impact | Mitigation |
|---|---|---|
| VM kernel lacks `xfrm_user` or `esp4`, or autoload is blocked | XFRM server cannot install SAs | Read-only `/proc/modules` preflight; `libipsec` variant; never `modprobe` from the fixture |
| Autoload persists modules on the VM | VM kernel state changes, though the runner is untouched | Accept as precedent (M1 `wireguard`), or use libipsec; record in the evidence report |
| Docker rootless on the VM | The port driver may rewrite the source IP (still NAT, still encapsulated). XFRM netlink in a user namespace and module autoload from it are `[UNVERIFIED]`. | Check `docker info --format '{{.SecurityOptions}}'` for `rootless` in preflight; prefer libipsec if rootless |
| Oracle floats to 4500 | False oracle failure | `local_port = 4500` (§3) |
| Leaking key dumps through the sanitizer | Key material in committed evidence | Block-based redaction (§2.4) plus the existing key-leak `git grep` check, extended to PSK values |
| Conflicts with M1/M2 | Overlapping names, labels or subnets | `vpnrs.m3.run` label, `vpnrs-m3-*` names, `10.209.0.0/24`, M2's bridge-overlap check, Docker-assigned ports; XFRM state is per network namespace |
| strongSwan responder MTU, unpushed | Inner MTU is unknown to the client | Client default (about 1400); IKEv2 has no standard MTU attribute `[UNVERIFIED for strongSwan vendor attributes]` |
| Half-open SAs from probes and retries trigger COOKIE | The first real connect gets a COOKIE challenge | The engine must implement the COOKIE retry (RFC 7296 §2.6), or the fixture raises `charon.cookie_threshold` `[UNVERIFIED default]` |

## Limitations

- Nothing was run on the VM, so the XFRM-in-container behaviour, autoload and the `local_port = 4500` oracle fix are source-derived only.
- Windows support for strongSwan and libipsec, and the Apple entitlement details, were not verified against primary sources.
- No legal review. The aggregation and commercial-license readings are informational.
- The Rust-native path (`ryke`, building on `ipsec-parser` and RustCrypto) is out of this report's scope.

## Unresolved questions

1. Is the shared lab VM's Docker daemon rootless, and are `xfrm_user` and `esp4` already loaded? This decides between the XFRM and libipsec data planes.
2. Is loading IPsec kernel modules on the shared VM acceptable, given the M1 `wireguard` precedent?
3. Should PSK authentication be part of M3's exit criteria, or only certificate authentication, with EAP deferred to M4 (Fortinet)?

Status: DONE_WITH_CONCERNS
Summary: No non-Rust-native IKEv2 option fits Mode A under the license policy (embedding GPL libcharon+libipsec is the only technically viable one), and a single published 4500/udp port works with strongSwan because its Non-ESP marker logic is port-based. The recommended lab is debian:trixie-slim with strongSwan 6.0.1, kernel XFRM and a libipsec fallback, with keys captured via `ike 4`/`chd 4` logging.
Concerns/Blockers: XFRM inside the VM's Docker, the oracle `local_port = 4500` fix and rootless behaviour are unverified until a preflight runs; the M2 log sanitizer would not redact strongSwan's uppercase hex dumps.
