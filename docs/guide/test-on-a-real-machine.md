# Test on a real macOS, Windows or Linux machine

CI runs the client on virtual machines whose network never changes. `scripts/interop/desktop-live.py`
checks what only a real machine shows: a lost network, a move to another network, and sleep.
It takes about ten minutes for each profile.

## What you need

- Python 3.9 or later, nothing else.
- `vpn-client` for that system: `cargo build --release -p vpn-cli`, or see [install](install.md).
- A **test** VPN server with WireGuard, OpenVPN or IKEv2 and a profile for it
  ([profiles](profiles.md)). Do not use production credentials.
- A web server that only the tunnel reaches, with a file of at least 1 MB. In the
  [Debian lab](debian-interop-lab.md) that is `172.30.54.10:80` and `/vpnrs-64m`.
- For the network change a second network, such as a phone hotspot, from which the VPN server
  can also be reached.

## Run

As your normal user, not as administrator or root:

```bash
python3 scripts/interop/desktop-live.py --client target/release/vpn-client \
    --profile my-test --http 172.30.54.10:80 --path /vpnrs-64m
```

On Windows use `py` and `vpn-client.exe`. `--profiles-dir DIR` selects another profile
directory. The script asks before each change of the network; `s` skips one.
`--no-questions` skips them all, and then the run proves nothing more than CI does.

## What it checks

| Check | Passes if |
| --- | --- |
| Rights | Everything works without administrator rights |
| No tunnel, no access | The web server cannot be reached before the connection |
| Transfer | Four downloads have the same content |
| The system stays as it is | Interfaces, routes and DNS are the same before, during and after |
| Network off and on, another network, sleep | The same session carries traffic again within five minutes |
| Cleanup | No process and no listener are left after the disconnect |

The client runs in user space. It creates no tunnel interface, route or DNS entry on the
system, so full tunnel and DNS leaks of other programs are outside what it does: only programs
that use its proxy or port forward are in the tunnel.

## Result

`desktop-live-result.json` names the system, the client version and each result. It holds no
address, name or key, so you can attach it to an issue. If a check fails, run it again with
`RUST_LOG=debug` and read the log yourself before you share it: it does contain addresses.
