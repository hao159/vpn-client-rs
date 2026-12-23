# Desktop clients against stock OpenVPN and strongSwan

The public `VpnClient` on macOS and Windows connects to stock OpenVPN 2.6.14 and
strongSwan 6.0.1 and passes echo, tunnel DNS and a rebind for each protocol. This tests the
library's userspace session on those systems. It does not test an OS VPN client, a native
driver or the host's routes and DNS.

## How it runs

Hosted runners cannot reach the lab VM, run Linux containers or start a hypervisor. The
[workflow](../../.github/workflows/desktop-stock-peer.yml) therefore starts the peers in a
disposable Debian 13 cloud guest under QEMU's emulator (TCG) on the same runner. QEMU
forwards only three loopback ports to the guest: OpenVPN UDP 1194, IKE/ESP UDP 4500 and a
control port.

- [`run.py`](../../scripts/interop/desktop-guest/run.py) downloads the pinned image and
  checks its SHA-512. It serves the cloud-init seed on loopback, boots the guest, takes the
  client's files and runs each case. At the end it stops QEMU and deletes the client key and
  passwords.
- [`peer-setup.sh`](../../scripts/interop/desktop-guest/peer-setup.sh) installs Debian's
  packages in the guest and makes a throwaway PKI and EAP passwords. It configures the peers
  from the Linux labs' own files: `m2-server.conf`, `m3-swanctl.conf`, and
  `m3-strongswan.conf` with kernel-libipsec ESP. It also starts the echo services and the
  `m1-dns-peer.py` responders.
- [`control.py`](../../scripts/interop/desktop-guest/control.py) restarts OpenVPN per case.
  For the rebind case it drops the server's first renegotiation, as `run-m2.sh tran-window`
  does. It answers the host's checks with counts and never returns a log.
- [`desktop-stock-peer.py`](../../scripts/interop/desktop-stock-peer.py) runs one exact
  ignored test per case. A case passes only if its exact name and `1 passed; 0 failed`
  appear in the output.

`run.py` then checks the peer's side of each case:

| Case | Test | Peer evidence |
| --- | --- | --- |
| `openvpn-echo` | `live_openvpn_echo` | `vpnrs-proto` connected and sent its exit notification |
| `openvpn-dns` | `live_openvpn_udp_dns` | As above, and the responder counted UDP A and AAAA queries plus the TCP fallback |
| `openvpn-rebind` | `live_openvpn_key_expiry_rebind` | The dropped renegotiation failed, then `vpnrs-proto` connected a second time |
| `ikev2-echo` | `live_ipsec_echo` | One new IKE SA of `rw-proto`, none left after the disconnect |
| `ikev2-dns` | `live_ipsec_udp_dns` | One new IKE SA of `rw-dns`, none left, and A and AAAA queries for the run's name |
| `ikev2-rebind` | `live_reauth_rebind` | Two IKE SAs of `rw-reauth`, from the `AUTH_LIFETIME` reconnect, none left |

## Results

[Run 50581470011 at `e5a5da1`](https://github.com/hao159/vpn-client-rs/actions/runs/50581470011):

| Client OS | Guest ready | Cases | Job time |
| --- | ---: | --- | ---: |
| [macOS 26 (arm64)](https://github.com/hao159/vpn-client-rs/actions/runs/50581470011/job/156075369591) | 193 s | 6/6 PASS, all peer checks passed | 8 min 19 s |
| [Windows Server 2025](https://github.com/hao159/vpn-client-rs/actions/runs/50581470011/job/156075369452) | 126 s | 6/6 PASS, all peer checks passed | 7 min 24 s |

Earlier runs gave the same macOS result at
[`f1d791f`](https://github.com/hao159/vpn-client-rs/actions/runs/50575443985) and
[`3d17504`](https://github.com/hao159/vpn-client-rs/actions/runs/50578428248). Windows
failed in both: a Windows checkout gives the setup script CRLF line endings, so cloud-init
could not run it. `run.py` now sends the guest files with LF line endings and stops as
soon as cloud-init's final stage fails. Before CI, the same six cases passed with a Linux
client against the guest on the lab VM.

## Limits

- The peers run on the same machine, behind QEMU's user-mode network, which translates
  addresses. The path is loopback, not a routed network or the internet.
- Only the library's userspace session is tested. Host routes, DNS settings, adapters, the
  CLI and the daemon are not tested on macOS or Windows.
- The client's IPv6 inner traffic is not tested; an AAAA answer is not an IPv6 payload.
- The Linux leak audit (strace) does not run on these systems.
- The job runs when the guest scripts, the shared lab files or the two test suites change,
  and weekly. A change to the OpenVPN or IKEv2 engine alone waits for the weekly run.
- The image is a dated Debian build; when cloud.debian.org removes it, update the name
  and SHA-512 in `run.py`.

## Running it locally

On a disposable machine with QEMU and the Rust toolchain:

```text
python3 scripts/interop/desktop-guest/run.py --disposable-loopback-fixture \
    --work-dir <new dir> --cache-dir <image cache> [case ...]
```

`--qemu-dir` names QEMU's directory when it is not on `PATH`. With no case named, all of them
run. `desktop-stock-peer.py` alone still runs one case against a peer you provide on a
literal loopback endpoint, with the variables the linked tests document.
