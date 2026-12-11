# M7 lab interop: OpenVPN half

Date: 2026-12-11 (America/Los_Angeles). Branch `test/m7-lab-openvpn`, based on `origin/main` at `a232963`.
Scope: the OpenVPN fixture variants, live tests and steps 1, 2 and 6 of
`plans/261211-1127-m7-production-openvpn-ipsec/phase-11-lab-interop-and-leak-runs.md`.
The IPsec half, the leak-audit script changes, the CLI run (step 3), the M7 leak audits (step 4)
and the shared interop report are out of scope.

## Result

Every OpenVPN case passed: 11 of 11 cases, with 0 N/A. Each variant was first checked with the
stock `openvpn` client (the oracle), and then with our client. The soak cases and the key-expiry
case ran three times each, and every run passed (3 of 3, so the 2-of-3 gate was not needed).

Step 6 finding: when the client never answers a server-started renegotiation, OpenVPN 2.6.23
keeps the old key and the client instance. The tunnel stayed usable for 150 s with no echo
gap, which is past the server's 120 s `ping-restart`. The user's decision (the client keeps the
old key until it expires) is consistent with the server, so the client was not changed.

Key expiry (the `tran-window` case): with a 30 s `tran-window`, the server retires the old key
30 s after the ignored renegotiation started, and silently restarts the client instance. A
rebinding session then went `Reconnecting` → `Connected` on a fresh tunnel when the client's 60 s
`ping-restart` fired, and the echo worked again. The echo outage was 60.5 to 62.5 s.

No client bug was found. Three fixture problems were fixed (see "Fixture problems found and fixed").

## Versions

| Component | Version |
|---|---|
| Server and oracle image | `alpine:3.23`, OpenVPN 2.6.23 (from the fixture's own version check) |
| Lab VM | `hao@10.222.1.115`, kernel 5.15.0-202-generic, Docker 29.6.1 |
| Runner | rustc 1.100.1, OpenSSL 3.5.9 (PKI), strace 6.13 (leak audit) |

## How the cases run

Each case is `VPNRS_VM=hao@10.222.1.115 ak host gate -- scripts/interop/run-m2.sh <case>`. That
command brings up the variant, runs the stock-client oracle and its variant check, runs the probe
(except for tls-crypt and tls-auth, whose server drops an unauthenticated reset), and then runs
the exact Cargo test. It then asserts the server-log or fixture evidence, tears down and compares
the host snapshot. Every run ended with `teardown: PASS` and `host-snapshot: PASS`.

| Case | Server variant (appended to `m2-server.conf`) | Test |
|---|---|---|
| `reneg` | `reneg-sec 10`, `hand-window 5` | `vpn-openvpn` `live_reneg_soak` (105 s) |
| `reneg-client` | `reneg-sec 0`; client `reneg_sec` 15 s | `live_reneg_client` (50 s) |
| `auth` | `auth-user-pass-verify /etc/openvpn/auth.sh via-file` | `live_auth` |
| `auth-token` | auth plus `auth-gen-token`, `reneg-sec 60`, `hand-window 25` | `live_auth_token` (150 s) |
| `tls-crypt` | `tls-crypt` key from `openvpn --genkey secret`, plus `reneg-sec 10`, `hand-window 5` | `live_tls_crypt` (25 s) |
| `tls-auth` | `tls-auth <key> 0` (client direction 1, SHA1), plus `reneg-sec 10`, `hand-window 5` | `live_tls_auth` (25 s) |
| `failover` | a second published port with no listener (ICMP port unreachable) | `live_failover` |
| `failover-blackhole` | a second published port dropped by `iptables -I INPUT ... -j DROP` in the server | `live_failover_blackhole` |
| `dns` | `m1-dns-peer.py` on 10.208.0.1:53 and a UDP echo on 10.208.0.1:7 | `vpn-client-rs` `live_openvpn_udp_dns`, run under `scripts/leak/audit.sh --live` |
| `reneg-ignore` (step 6) | `reneg`, with the server's `SOFT_RESET_V1` dropped until its first renegotiation fails | `live_reneg_soak` with `VPNRS_OVPN_SOAK_SECS=150` |
| `tran-window` | `reneg-sec 10`, `hand-window 5`, `tran-window 30`, with the same drop window as `reneg-ignore` | `vpn-client-rs` `live_openvpn_key_expiry_rebind` (a `connect_rebinding` session) |

The tls-crypt and tls-auth variants also renegotiate. This goes slightly beyond the plan's text,
but it is the combination that research §5 recommends. It is the only way to check the static key
across new key slots.

## Results per case

The echo stream sends an ICMP echo every 100 ms. "Max gap" is the longest time without a reply.
Server counts are lines of the stock server's log for `vpnrs-proto` after its first handshake.

| Case | Run id | Oracle | Our client | Server / fixture evidence |
|---|---|---|---|---|
| reneg #1 | `m2rn-20261211222215-2163058-40a59c24` | 2 TLS handshakes in 13 s, echo after renegotiation | 1051 sent, 1050 received, max gap 104 ms; 10 renegotiations completed | 10 `TLS: soft reset`, 10 `Control Channel: TLSv1.3`, 0 `TLS Error` |
| reneg #2 | `m2rn-20261211223512-2176439-d88fff30` | as #1 | 1051/1050, max gap 102 ms; 10 renegotiations | 10 soft resets, 10 handshakes, 0 `TLS Error` |
| reneg #3 | `m2rn-20261211224217-2181078-3c39f353` | as #1 | 1051/1050, max gap 103 ms; 10 renegotiations | 10 soft resets, 10 handshakes, 0 `TLS Error` |
| reneg-client #1 | `m2rc-20261211221854-2159993-7888778c` | 2 handshakes with oracle `reneg-sec 15` | 500/500, max gap 104 ms; 3 renegotiations completed | 0 `TLS: soft reset` (the server never started one), 3 handshakes, 0 `TLS Error` |
| reneg-client #2 | `m2rc-20261211223737-2177855-705b7135` | as #1 | 500/500, max gap 104 ms; 3 renegotiations | 0 soft resets, 3 handshakes, 0 `TLS Error` |
| reneg-client #3 | `m2rc-20261211224448-2181996-bbdf4489` | as #1 | 500/500, max gap 104 ms; 3 renegotiations | 0 soft resets, 3 handshakes, 0 `TLS Error` |
| auth | `m2au-20261211221709-2155246-9f7daaed` | connected; the verify script ran | right password: connected and echoed; wrong password and a 127-byte wrong password: `Rejected("server: AUTH_FAILED,bad credentials")` | verify script ran 3 times during the test; 2 `verification failed` lines |
| auth-token #1 | `m2at-20261211222604-2169418-f47ec6de` | `PUSH_REPLY` carries `auth-token` | 1500/1500 over 150 s, max gap 104 ms; 2 renegotiations | verify script ran **once**; 2 handshakes, 0 `TLS Error` |
| auth-token #2 | `m2at-20261211223207-2175259-eb9170ca` | as #1 | 1500/1500, max gap 104 ms; 2 renegotiations | verify script ran once; 2 unsolicited `PUSH_REPLY,auth-token` refreshes |
| auth-token #3 | `m2at-20261211223914-2178826-e804c677` | as #1 | 1501/1500, max gap 104 ms; 2 renegotiations | verify script ran once; 2 token refreshes, 0 `TLS Error` |
| tls-crypt | `m2tc-20261211221341-2150986-9fdcd9a9` | connected with the generated key | 250/250, max gap 103 ms; 2 renegotiations | 2 handshakes, 0 `TLS Error`, no data-channel errors |
| tls-auth | `m2ta-20261211221440-2153190-33f5becf` | connected with key direction 1 | 250/250, max gap 102 ms; 2 renegotiations | 2 handshakes, 0 `TLS Error`, no HMAC or decrypt errors |
| failover | `m2fo-20261211221536-2154064-c6f13c80` | dead port tried first, then the live port | `RemoteSelected(dead)`, `RemoteSelected(live)`, `HandshakeCompleted`; failed over after 2 ICMP errors and connected in 1039 ms; echo OK | `[vpnrs-proto] Peer Connection Initiated` |
| failover-blackhole | `m2fb-20261211221611-2154397-e9beb1ff` | dead port tried first (`server-poll-timeout 5`) | the same event order; the dead remote's share timed out after 14.7 s, connected in 14782 ms within the 30 s deadline; echo OK | 5 of the test's packets hit the DROP rule |
| dns | `m2dns-20261211222140-2162396-52145abb` | UDP echo; `nslookup` A and AAAA through the tunnel | UDP echo on the first attempt from 10.208.0.1:7; `resolve("service.m2.test")` = `[10.208.0.11, fd08::11]` | responder counted 1 more A and 1 more AAAA UDP query; leak audit `trace clean; endpoints reached: 10.222.1.115:32928` |
| reneg-ignore #1 (45 s) | `m2ri-20261211222456-2164832-6870f9b1` | (reneg oracle above) | 451 sent, 450 received, max gap 106 ms | see step 6 |
| reneg-ignore #2 (150 s) | `m2ri-20261211222918-2173913-f5f6b4b7` | | 1500/1500, max gap 103 ms | 27 `TLS key negotiation failed` lines (one every 5 s), no instance restart until our exit |
| tran-window #1 | `m2tw-20261211225143-2193729-17bc0a0e` | 2 handshakes in 13 s, echo after renegotiation | last echo on the old key at 39.5 s; `Reconnecting` 100.0 s; `Connected` 100.0 s; echo again at 100.0 s; **outage 60.5 s** | `killed expiring key` and `SIGUSR1[soft,tls-error]` at soft reset + 30 s; a second `[vpnrs-proto] Peer Connection Initiated` |
| tran-window #2 | `m2tw-20261211225421-2194729-09304ede` | as #1 | old key until 39.5 s; `Reconnecting` 100.0 s; `Connected` 102.0 s; **outage 62.5 s** | as #1 |
| tran-window #3 | `m2tw-20261211225645-2196080-79d79d0b` | as #1 | old key until 39.0 s; `Reconnecting` 99.5 s; `Connected` 99.5 s; **outage 60.5 s** | as #1 |

Earlier runs, kept for the record: `m2-20261211220201-2131950-25d65889` was the baseline `smoke` on
main, and it passed. `m2dns-20261211221822-2159750-20d73c70` was the first dns run; it failed in
the oracle because of the fixture's UDP echo (see below).

## Step 6: the renegotiation failure path

Method: the `reneg` variant ran with a rule in the server container,
`iptables -I OUTPUT -p udp --sport 1194 -m u32 --u32 '0>>22&0x3C@8>>24&0xF8=0x18' -j DROP`. The
rule drops opcode 3, which is `P_CONTROL_SOFT_RESET_V1`. It went in 2 s after `vpnrs-proto`
connected, and came out as soon as the server logged the failed renegotiation. To the server, this
is a client that never answers its renegotiation. Our client's behaviour was not changed. It never
saw the soft reset, so it kept its current key.

Server log of run `m2ri-20261211222456-2164832-6870f9b1` (addresses are lab addresses):

```
22:25:25 vpnrs-proto/192.168.111.202:41336 TLS: soft reset sec=10/10 bytes=12615/-1 pkts=194/0
22:25:30 vpnrs-proto/192.168.111.202:41336 TLS Error: TLS key negotiation failed to occur within 5 seconds (check your network connectivity)
22:25:30 vpnrs-proto/192.168.111.202:41336 TLS Error: TLS handshake failed
22:25:30 vpnrs-proto/192.168.111.202:41336 TLS: move_session: dest=TM_LAME_DUCK src=TM_ACTIVE reinit_src=1
22:25:35 vpnrs-proto/192.168.111.202:41336 TLS Error: TLS key negotiation failed to occur within 5 seconds (check your network connectivity)
... the same pair every 5 s ...
22:26:00 vpnrs-proto/192.168.111.202:41336 SIGUSR1[soft,remote-exit] received, client-instance restarting
```

Findings:

- At `hand-window`, the server does **not** reset the client instance. It moves the session that
  holds the working key to `TM_LAME_DUCK` and re-initialises the active session. This matches the
  research's reading of `ssl.c:3414-3440`.
- The old key keeps carrying data. Both runs had no echo gap over 106 ms after the failure: 30 s
  in run 1, and 145 s in run 2, past the server's `ping-restart 120`. The only instance restart
  is the client's own exit notification at the end of the test (`remote-exit`).
- The re-initialised active session times out again every `hand-window` (27 lines in 150 s), and
  the server starts no further renegotiation for this client. The old key therefore lives until
  the server's `tran-window` (3600 s by default) retires the lame duck. We did not wait for that
  expiry in the lab; the 3600 s figure comes from the source, not from a run.
- Conclusion: OpenVPN 2.6.23 keeps the old key and the session usable after an ignored
  renegotiation. The user's decision (keep the old key until it expires) stands, so the client
  was not changed.

## Fixture problems found and fixed

- **UDP echo.** `socat UDP4-RECVFROM:7,fork EXEC:cat` (and `PIPE`) answered only the first
  datagram. The forked child holds its peer, and later datagrams went unanswered. This broke the
  first dns oracle run. The echo is now a one-line Python `recvfrom`/`sendto` loop, which answered
  3 of 3 datagrams in a manual check.
- **Key-leak check with static keys.** `check_tree_for_keys` builds `git grep -F` patterns from
  every non-armour line of a key file. `openvpn --genkey` writes `#` comment lines, and `#` would
  match almost any file, which would give a false leak report. Comment and blank lines are now
  skipped.
- **Deltas.** The oracle also queries the DNS responder, hits the blackhole and runs the verify
  script. So the auth, dns and blackhole checks compare each counter with its value just before
  the test.

## Offline checks

All three ran through `ak host gate`, and all passed:

- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo fmt --all --check`
- `cargo test -p vpn-openvpn -p vpn-client-rs --all-features`: 0 failed; the live tests are ignored

## Secrets

- The static key (`pki/static.key`) and the run password (`auth.txt`, username line and password
  line, mode 0600) are created under the gitignored `target/interop-m2/<run>/`. Teardown checks
  both against the tree with `git grep` and then deletes them. Every run printed
  `leak-check PASS (no run key material in the tree)`, and auth runs also printed
  `leak-check PASS (no run password in the tree)`.
- The server copy of the password is `/etc/openvpn/auth-user`, and the verify script reads it
  from there. Both live only in the run-labelled container, which teardown removes.
- Server logs pass through the fixture's `sanitize`, which removes `auth-token` values and long hex
  runs. This report quotes no key, password or token.

## Lab hygiene

- Every container and network carried the run label `vpnrs.m2.run=<id>` and the `vpnrs-m2-` name
  prefix. The m3 fixture's resources were not touched.
- Two manual fixtures were brought up for exploration (`m2x-reneg-140734`, `m2x-dns-142032`).
  Both were torn down with `m2-fixture.sh down` ("no owned containers, networks or local keys
  remain").

## Key expiry under a rebinding session (`tran-window`)

Method: this is step 6's dropped renegotiation, against a server with `tran-window 30`. The client
is a `VpnClient::connect_rebinding` session with `max_attempts` 3. The test probes a TCP echo
through 10.208.0.1:7 every 500 ms, records the `StateChanged` events, and stops at the first
echo on the new tunnel (the cap is 240 s). It asserts:

- the old key carried traffic for at least 30 s, which is past `hand-window`;
- the session went `Reconnecting`, then `Connected`;
- the echo worked afterwards.

`run-m2.sh` also asserts the failed renegotiation and a second full connection of `vpnrs-proto`
in the server log.

Server log of run `m2tw-20261211225143-2193729-17bc0a0e`:

```
22:52:39 vpnrs-proto/192.168.111.202:50667 TLS: soft reset sec=10/10 bytes=12704/-1 pkts=182/0
22:52:44 vpnrs-proto/192.168.111.202:50667 TLS: move_session: dest=TM_LAME_DUCK src=TM_ACTIVE reinit_src=1
22:53:09 vpnrs-proto/192.168.111.202:50667 TLS: tls_multi_process: killed expiring key
22:53:09 vpnrs-proto/192.168.111.202:50667 SIGUSR1[soft,tls-error] received, client-instance restarting
22:54:08 192.168.111.202:43927 [vpnrs-proto] Peer Connection Initiated with [AF_INET]192.168.111.202:43927
```

Client log of the same run: `no authenticated traffic from the server for 60s (ping-restart)`,
followed by a second `openvpn handshake completed`.

Findings:

- The lame-duck key expires exactly `tran-window` after the renegotiation started (22:52:39 +
  30 s). The server then drops the whole client instance (`SIGUSR1[soft,tls-error]`). It sends
  nothing to the client, so the client cannot tell at once that the server has gone.
- The client never saw the soft reset, so it has no end of life for its key. It detects the loss
  through `ping-restart`: the 60 s that the server pushes, measured from the last authenticated
  packet. The session then reconnects through `Reconnecting` (the backoff was 0 to 2 s) and gets
  the same address. The echo works again at once.
- The outage was 60.5 to 62.5 s. That is the server's `ping-restart` push plus the reconnect.
  A stock OpenVPN client in the same position relies on the same `ping-restart`, so this is not
  a client bug. A shorter outage would need the client to stop trusting its key on its own
  timer when it misses a renegotiation. That would change the keep-the-old-key decision, so it is
  left as is.
