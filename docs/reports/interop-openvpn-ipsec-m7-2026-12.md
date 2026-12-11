# OpenVPN and IPsec M7 interop evidence (2026-12)

Date: 2026-12-11 (America/Los_Angeles). Decision: [ADR 0011](../adr/0011-production-openvpn-and-ipsec.md). Runners: [`scripts/interop/run-m2.sh`](../../scripts/interop/run-m2.sh) (OpenVPN) and [`run-m3.sh`](../../scripts/interop/run-m3.sh) (IPsec), with the CLI driver [`cli-live.sh`](../../scripts/interop/cli-live.sh) and the leak audit [`scripts/leak/audit.sh`](../../scripts/leak/audit.sh).

The client ran as a non-root user on Linux. All values come from the runners' sanitized output and from the stock servers' own logs. No password, private key, static key, token or session key from these runs was recorded.

## Result

Every M7 feature that has a live case passed against OpenVPN 2.6.23 and strongSwan 6.0.1. 28 items passed:
- 11 OpenVPN cases and 7 IPsec cases;
- the rekey known-answer test;
- 2 CLI runs;
- 4 leak audits;
- 3 negative controls (2 for the daemon, plus the offline self-check).

2 items are N/A, each with its reason below.

- Each soak and long case passed 3 of 3 runs (the gate was 2 of 3).
- The CLI drove an imported OpenVPN profile and an IPsec TOML profile through the daemon, with the password typed into the relayed prompt on a terminal.
- The leak audits are clean, with every renegotiation or rekey inside one audited tunnel. The daemon audits for both protocols are clean, and every negative control was caught.
- Every run left the runner's host snapshot unchanged. Every IPsec run also left the VM's IPsec kernel modules unchanged.

One client bug was found and fixed: a client CHILD SA rekey against a PFS gateway in another group (see [IPsec](#ipsec)). No other client change was needed.

## Versions

| Component | Version |
| --- | --- |
| OpenVPN server and oracle | OpenVPN 2.6.23, `alpine:3.23` |
| strongSwan gateway and oracle | strongSwan `6.0.1-6+deb13u9`, `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, kernel-libipsec (userspace ESP), XFRM blocked by seccomp |
| Lab VM | Ubuntu 22.04, kernel 5.15.0-202-generic, Docker 29.6.1 |
| Runner | Debian 13, kernel 6.12.118, rustc 1.100.1, Python 3.13.5, strace 6.13, OpenSSL 3.5.9 (PKI) |

## Step results

| Step | Result | Runs |
| --- | --- | --- |
| 1. Fixture variants, each first checked by the stock client (the oracle) | PASS. The OpenVPN variants are `reneg`, `reneg-client`, `auth`, `auth-token`, `tls-crypt`, `tls-auth`, `failover`, `failover-blackhole` and `dns`. The IPsec connections are `rw-rekey`, `rw-rekey-pfs`, `rw-client-rekey`, `rw-client-rekey-pfs`, `rw-reauth` and `rw-dns`. One item is N/A: the strongSwan oracle on the five new IPsec connections, because the fixture's oracle has only its own identity. The gateway's own log is the check for those connections. | see the two tables below |
| 2. Live cases with server-log assertions | PASS: 11 of 11 OpenVPN cases and 7 of 7 IPsec cases | [OpenVPN](#openvpn), [IPsec](#ipsec) |
| 3. The CLI live run | PASS for OpenVPN and for IPsec | [CLI](#cli) |
| 4. Leak audits | PASS: the library audits with renegotiation or rekey inside the window, the daemon audit for both protocols, the negative controls, and the host snapshots | [Leak audits](#leak-audits) |
| 5. Rekey known-answer test from a strongSwan capture | PASS: 22 values, reproduced byte for byte by `keys::tests::strongswan_rekey_capture_reproduces_every_key`. One item is N/A live: strongSwan deleting both CHILD SAs when it rejects a rekey response was confirmed from the 6.0.1 source, because the client has no hook to corrupt its own rekey response. | `m3katr-20261211222306-2163659-39847438` |
| 6. The OpenVPN renegotiation failure path | Recorded. The server keeps the old key after an unanswered renegotiation; see [Findings](#findings). | `m2ri-…`, `m2tw-…` |
| 7. This report | — | — |

## OpenVPN

Every case below ran through `run-m2.sh <case>`. The runner brings the variant up, runs the oracle and its variant check, runs the probe (except for tls-crypt and tls-auth), runs the exact Cargo test, asserts the server log, tears down and compares the host snapshot. Details: [lab report](../../plans/reports/fullstack-developer-261211-1405-m7-lab-openvpn.md).

| Case | Test | Runs | Result |
| --- | --- | --- | --- |
| reneg | `live_reneg_soak` (105 s) | `m2rn-20261211222215-2163058-40a59c24`, `m2rn-20261211223512-2176439-d88fff30`, `m2rn-20261211224217-2181078-3c39f353` | 10 server-started renegotiations per run, so the key id wraps from 7 to 1; longest echo gap 102 to 104 ms; 0 `TLS Error` |
| reneg-client | `live_reneg_client` (50 s) | `m2rc-20261211221854-2159993-7888778c`, `m2rc-20261211223737-2177855-705b7135`, `m2rc-20261211224448-2181996-bbdf4489` | 3 client-started renegotiations per run, 0 started by the server; 500 of 500 echoes |
| auth | `live_auth` | `m2au-20261211221709-2155246-9f7daaed` | the right password connected; a wrong one and a 127-byte wrong one got `AUTH_FAILED`; the verify script ran 3 times |
| auth-token | `live_auth_token` (150 s) | `m2at-20261211222604-2169418-f47ec6de`, `m2at-20261211223207-2175259-eb9170ca`, `m2at-20261211223914-2178826-e804c677` | the verify script ran once in 150 s, across 2 renegotiations and 2 token refreshes |
| tls-crypt | `live_tls_crypt` | `m2tc-20261211221341-2150986-9fdcd9a9` | 250 of 250 echoes across 2 renegotiations |
| tls-auth | `live_tls_auth` | `m2ta-20261211221440-2153190-33f5becf` | 250 of 250 echoes across 2 renegotiations, key direction 1 |
| failover | `live_failover` | `m2fo-20261211221536-2154064-c6f13c80` | the closed remote was tried first; connected in 1039 ms after 2 ICMP errors |
| failover-blackhole | `live_failover_blackhole` | `m2fb-20261211221611-2154397-e9beb1ff` | the dropped remote timed out its share; connected in 14.8 s, inside the 30 s deadline |
| dns | `live_openvpn_udp_dns` (under the leak audit) | `m2dns-20261211222140-2162396-52145abb` | a UDP echo; `service.m2.test` resolved to `10.208.0.11` and `fd08::11` by the responder behind the server; trace clean |
| reneg-ignore | `live_reneg_soak` with the server's first renegotiation unanswered | `m2ri-20261211222456-2164832-6870f9b1` (45 s), `m2ri-20261211222918-2173913-f5f6b4b7` (150 s) | the echo stream ran on with no gap over 106 ms |
| tran-window | `live_openvpn_key_expiry_rebind` | `m2tw-20261211225143-2193729-17bc0a0e`, `m2tw-20261211225421-2194729-09304ede`, `m2tw-20261211225645-2196080-79d79d0b` | after the key expired, the session went `Reconnecting` then `Connected` and echoed again; the outage was 60.5, 62.5 and 60.5 s |

The baseline `smoke` run `m2-20261211220201-2131950-25d65889` also passed.

## IPsec

Each case ran through `run-m3.sh`, as its own EAP user against its own gateway connection. The gateway log was checked on the case's own slice: no failed rekey, expired SA or missed reauthentication, and no SA left afterwards. Details: [lab report](../../plans/reports/fullstack-developer-261211-1405-m7-lab-ipsec.md).

The runs were:
- `all-long`, three times: `m3-20261211222845-2173329-181222ca`, `m3-20261211223944-2179798-9204f0a9` and `m3-20261211224939-2191003-cbb1e506`;
- `all-lab` as a regression: `m3-20261211222714-2171784-1eafad32`;
- `retry`: `m3rt-20261211223836-2178422-c96325ed`.

| Case | Test | Result (each of 3 runs) |
| --- | --- | --- |
| child-rekey | `live_child_rekey` (75 s) | 2 gateway CHILD rekeys answered; at least 150 of 151 echoes |
| ike-rekey | `live_ike_rekey` (105 s) | 1 gateway IKE rekey and 3 CHILD rekeys; at least 210 of 211 echoes |
| rekey-pfs | `live_rekey_pfs` (75 s) | 2 CHILD rekeys with ECP-256 |
| client-rekey | `live_client_rekey` (100 s; client lifetimes 20 s and 45 s) | 4 client CHILD rekeys and 2 client IKE rekeys, none declined |
| client-rekey-pfs | `live_client_rekey_pfs` (100 s) | 4 CHILD rekeys, each retried once in ECP-384 after `INVALID_KE_PAYLOAD`; 2 IKE rekeys |
| reauth | `live_reauth_rebind` | the gateway's `AUTH_LIFETIME` led to `Reconnecting` at 63 s, then `Connected` with the same tunnel configuration; a TCP echo worked before and after |
| udp-dns | `live_ipsec_udp_dns` | a UDP echo; a run-unique name resolved (A and AAAA) through the tunnel responder |

The longest echo gap in any run was 507 ms; echo requests go out every 500 ms.

**Client bug found and fixed.** The first `client-rekey-pfs` attempt failed at 22 s with `NO_PROPOSAL_CHOSEN`. The rekey's first proposal listed only the IKE SA's group. strongSwan matches the proposal before it checks the key share, so it never answered `INVALID_KE_PAYLOAD`. The first proposal now lists the key share's group first and then every other supported group. The gateway then names its group, and the request is retried once in that group. The fix and its regression test are `crates/vpn-ipsec/src/proposal.rs`, `the_child_rekey_offer_lists_every_group_with_the_key_share_group_first`, merged in PR #43.

## CLI

`run-m2.sh cli` (auth variant) and `run-m3.sh cli` (lab fixture, the `proto` user) bring up the fixture and run the oracle and the probe. They then run `cli-live.sh`, which:

- drives the debug `vpn-client` binary through a daemon in a private runtime directory;
- types the password with [`cli-pty.py`](../../scripts/interop/cli-pty.py) on a pseudo-terminal, reading it from the fixture's run file. The password is never printed, and the run fails if it shows up in the terminal output.

| Step | OpenVPN, run `m2cli-20261211234215-2243952-3946b2ce` | IPsec, run `m3cli-20261211234257-2244842-b300b08d` |
| --- | --- | --- |
| Profile | `vpn-client profiles import` of a `.ovpn` with the CA, certificate and key beside it, `verify-x509-name … name` and an `auth-user-pass` file holding the username **and** the password. The profile got the username, no `password_file`, and the password appears in no profile file. | A TOML profile with `gateway`, `gateway_id`, `ca_file` and `eap_identity`, and no `password_file` |
| `connect` on a terminal | one prompt, `[vpn-client lab-openvpn → 10.222.1.115:32950] OpenVPN password for vpnrs:`, answered; `connected lab-openvpn session-1` | one prompt, `[vpn-client lab-ipsec → 10.222.1.115:32951] IPsec password for vpnrs-proto@vpnrs-m3.test:`, answered; `connected lab-ipsec session-1` |
| `status --json` | one session, `connected`, `protocol` `openvpn`, `last_error` null | one session, `connected`, `protocol` `ipsec`, `last_error` null |
| `proxy` | TCP echo through `127.0.0.1:15018` to `10.208.0.1:7`; the session stayed connected after the proxy exited | TCP echo through `127.0.0.1:15019` to `10.209.0.1:7`; the same |
| `disconnect` | `disconnected lab-openvpn`; `status --json` lists no session | the same for `lab-ipsec` |
| Secrets | the password appears in no command output, terminal transcript, `status` document, profile file or daemon log | the same |
| Server evidence | the verify script ran exactly twice (the prompted connect and the daemon audit), and there were 2 `[vpnrs-proto] Peer Connection Initiated` lines, with no data-channel errors | 2 `IKE_SA rw-proto[…] established` and 2 `received DELETE for IKE_SA rw-proto[`, with no failure lines and no SA left |

## Leak audits

The method is in the [leak-audit report](leak-audit-0.1.0.md#m7-runs).

| Audit | Run | Verdict |
| --- | --- | --- |
| `run-m2.sh --leak-audit reneg` (`live_reneg_soak` under strace, 105 s) | `m2rn-20261211234626-2246480-352075f1` | trace clean; only the server endpoint was reached (`10.222.1.115:32952`). The window held 10 renegotiations, all completed: 10 soft resets in the server log, 0 `TLS Error`, 1050 of 1050 echoes, longest gap 103 ms. |
| `run-m3.sh --leak-audit ike-rekey` (`live_ike_rekey` under strace, 105 s) | `m3-20261211234911-2248179-798d02d0` | trace clean; only the gateway endpoint was reached (`10.222.1.115:32953`). The window held 1 IKE rekey and 3 CHILD rekeys (driver and gateway logs), with 210 of 210 echoes and the longest gap 501 ms. |
| `audit.sh --daemon`, OpenVPN profile with a `password_file` (inside `run-m2.sh cli`) | `m2cli-20261211234215-2243952-3946b2ce` | `status: lab-openvpn-audit connected openvpn`; trace clean; only `10.222.1.115:32950` was reached |
| `audit.sh --daemon`, IPsec profile with a `password_file` (inside `run-m3.sh cli`) | `m3cli-20261211234257-2244842-b300b08d` | `status: lab-ipsec-audit connected ipsec`; trace clean; only `10.222.1.115:32951` was reached |
| Daemon negative control (`--expect-leak`), the same profiles with a host name as the server | both `cli` runs | caught twice: `resolver socket contacted` (`/var/run/nscd/socket`) |
| `audit.sh --self-check` (offline) | 2026-12-11, local | the checker's self-test passed, and all 4 negative-control tests were caught |

Host snapshots: every run above compared the runner's network snapshot before and after, and each printed `host-snapshot: PASS`. The IPsec runs also printed `vm-modules: PASS`. The VM's module set was `esp4 xfrm6_tunnel xfrm_algo xfrm_interface xfrm_user`, unchanged across each run. The M3 report saw `xfrm_algo xfrm_user`; the extra modules were already loaded before these runs.

## Findings

- **OpenVPN, an unanswered renegotiation.** OpenVPN 2.6.23 does not reset the client when a renegotiation fails at `hand-window`. It moves the working key to `TM_LAME_DUCK`, and the old key keeps carrying data. In the 150 s run the tunnel stayed up past the server's 120 s `ping-restart`, with no echo gap over 106 ms. The client's design keeps the old key until it expires, and it was not changed.
- **OpenVPN, key expiry.** With `tran-window 30`, the server retires the old key 30 s after the failed renegotiation started, and silently restarts the client instance. The client cannot see this. It recovers through its 60 s `ping-restart` (the server's push), and a rebinding session reconnects with the same address. The echo outage was 60.5 to 62.5 s, which is what a stock client in the same position also waits. A shorter outage would need the client to distrust its own key on a timer, which would change the keep-the-old-key decision.
- **strongSwan, a rejected rekey response.** When strongSwan 6.0.1 rejects the response to a CHILD SA rekey it started, it does not delete only the new SA. It sends one INFORMATIONAL that deletes both the failed replacement and the original SA (`child_rekey.c`, `build_i_delete_both_recreate`), then creates a new CHILD SA. The client treats that DELETE as the loss of the tunnel, and a rebinding session reconnects (`a_gateway_that_deletes_the_new_and_the_old_child_sa_ends_the_tunnel`). This comes from the source, not a live fault injection (N/A above).

## Scope and limits

- The evidence is Linux only. macOS and Windows have build and offline tests only.
- Each soak is minutes long, with the timers shortened in the fixtures and, for the client rekey cases, by the `testing` lifetime hook. The default lifetimes (OpenVPN `reneg-sec` 3600 s; IPsec CHILD 72 min and IKE 4.5 h) were not run live.
- Username and password over OpenVPN were run live with a client certificate only.
- The daemon audit covers one remote and one tunnel generation per trace. A failover, reconnect or reauthentication inside the window is out of its scope, and the checker refuses such a trace with `--one-endpoint`.
