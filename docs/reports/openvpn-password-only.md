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

## Independent OpenVPN 2.6.14 interop: PASS on Linux

The initial local sandbox lacked Docker and TUN. Separate, disposable
GitHub-hosted Linux runners subsequently passed the
[library test](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609679)
and [CLI test](https://github.com/hao159/vpn-client-rs/actions/runs/49125628473/job/151116609596)
against a stock server. Neither short test exercises renegotiation. See the
[Linux peer lab report](linux-peer-lab-2026-12.md) for run IDs, the separate
token-renewal case, exact prerequisites and reproduction. No external gateway
or developer VM was contacted. macOS and Windows live results remain unverified.

Use only the disposable, direct-bridge mode on a suitable native Linux runner.
Use only run-generated test credentials. **Password-only applies only to the isolated fixture**;
the server certificate is always validated against the run CA and exact server name.

```sh
VPNRS_DISPOSABLE_DOCKER=1 scripts/interop/run-m2.sh --leak-audit auth-only
VPNRS_DISPOSABLE_DOCKER=1 scripts/interop/run-m2.sh cli-auth-only
```

Both runs first check the stock client without a certificate. The first then requires one new
password verification for `VpnClient`, the assigned address, DNS, a byte-for-byte tunnel TCP echo
and an exit notification. The second exercises import, the daemon prompt, status, proxy, disconnect
and the daemon leak audit, requiring two new verifications and connections after the oracle.
Require successful teardown and unchanged host snapshots. Keep logs, raw traces and secrets out
of git; record only sanitized evidence from `target/interop-m2/<run-id>/summary.txt`.
