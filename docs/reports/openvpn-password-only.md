# OpenVPN: password authentication without a client certificate

**Scope.** Linux cloud run, 2026-12-13, Rust 1.100.1. Base: `f3152e6d121020a0641fd46a6a0c7ac803da6b1d`.
The [M7 lab results](interop-openvpn-ipsec-m7-2026-12.md) used a client certificate **and** credentials.
Those results are not evidence for password-only authentication.

## Executed locally

| Check | Result |
| --- | --- |
| OpenVPN library | 190 passed. The new `prompted_password_only_session_switches_to_the_token_without_reprompting` also passed five separate reruns. A scripted, in-tree rustls peer on localhost UDP requires no client certificate. One prompt supplies the password, the first echo triggers renegotiation, the second key uses the issued token, and an IP echo completes under that new key. This is **not** stock-server interop. |
| CLI import | 18 passed. `password_only_import_needs_no_client_key_and_keeps_the_server_pin` runs the actual binary on [a certificate-less input](../../crates/vpn-cli/tests/fixtures/ovpn/password-only.ovpn) with a test CA. Only the CA and TOML are written. Reloading retains the name check and username, with no password or client key. |
| Lab setup | Generated throwaway PKI and server configuration offline for `auth-only`, `auth` and `auth-token`. Only `auth-only` omitted both client identities. Dry-ran the generated CLI import for both `auth` and `auth-only` with no remote calls. Compiled and listed `live_openvpn_password_echo`; it stayed ignored. |

Reproduce locally from the repository root with dependencies cached:

```sh
cargo test --locked --offline --all-features -p vpn-openvpn --lib
cargo test --locked --offline --all-features -p vpn-cli --test import
cargo test --locked --offline --all-features -p vpn-client-rs --test live_openvpn -- --list
for f in scripts/interop/{run-m2,m2-fixture,cli-live}.sh; do bash -n "$f" || exit 1; done
```

## NOT RUN: independent OpenVPN 2.6 interop

No Docker host or TUN device was available in this cloud lab. No external gateway or user VM was contacted.
macOS and Windows live results remain unverified.

For a future isolated run, use a non-root Linux runner with Bash, OpenSSL, Python 3, iproute2,
strace, the Rust build tools and SSH access to a dedicated Docker lab host with `/dev/net/tun`.
Set `VPNRS_VM` and `VPNRS_VM_KEY` for that lab only (see [env.sh](../../scripts/interop/env.sh)).
The [M2 fixture](../../scripts/interop/m2-fixture.sh) requires a stock OpenVPN 2.6.x server
(default image `alpine:3.23`); record the actual package version and run IDs from each summary.
Use only run-generated test credentials. **Password-only applies only to the isolated fixture**;
the server certificate is always validated against the run CA and exact server name.

```sh
scripts/interop/run-m2.sh --leak-audit auth-only
scripts/interop/run-m2.sh cli-auth-only
```

Both runs first check the stock client without a certificate. The first then requires one new
password verification for `VpnClient`, the assigned address, DNS, a byte-for-byte tunnel TCP echo
and an exit notification. The second exercises import, the daemon prompt, status, proxy, disconnect
and the daemon leak audit, requiring two new verifications and connections after the oracle.
Require successful teardown and unchanged host snapshots. Keep logs, raw traces and secrets out
of git; record only sanitized evidence from `target/interop-m2/<run-id>/summary.txt`.
