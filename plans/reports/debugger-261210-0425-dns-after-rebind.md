# DNS failure after rebind in `live_session_rebind`: root cause

Date: 2026-12-10. Worktree: `.claude/worktrees/m6-lab-interop` (branch `feat/m6-lab-interop`).

## Outcome

The DNS failures come from datagram loss on the lab network, not from the client library, and rebind has nothing to do with them. The path from the VM (10.222.1.115) to the client host (192.168.111.202) drops 2-8% of VM-to-client packets after they leave the VM's NIC. The resolver sends each address family's UDP query exactly once, by design, and the live tests asserted an exact two-family answer from a single `resolve`. So one lost reply produced `[fd99::11]` (A reply lost), `[10.99.0.11]` (AAAA reply lost) or `Dns(Timeout)` (both lost).

The fix is in the test: commit `62b4d78`. After it, 8 of 8 consecutive `run-m1.sh rebind` runs passed. Three of those runs hit a lost reply that the bounded retry absorbed, and each would have failed before the fix.

## Answers to the questions

- **Are DNS datagrams lost, and in which direction?** Yes, replies are lost on the way back to the client. Queries always reached the peer: its DNS server counted them and its capture shows them arriving on wg0. Replies left the container and the VM NIC but never reached the client's WireGuard UDP socket.
- **Why only after rebind?** It is not only after rebind. Run `dbg-4` failed at the gen1 lookup, before any outage, with `Dns(Timeout)`, while the peer recorded both queries (`udp:service.m1.test.:1 = 1`, `:28 = 1`). Failures mostly show up after rebind because that part of the test makes more unretried DNS exchanges: the service lookup plus the UDP leg of the TCP-fallback name.
- **The candidate explanations, each ruled out:**
  - **Peer sending to an old endpoint:** ruled out. Every lost reply was addressed to the current client port; the same port received neighbouring datagrams.
  - **Stale socket, port collision, or conntrack/NAT state:** ruled out. Losses hit long-lived flows too. Session B's steady TCP echo lost 22 of 266 datagrams.
  - **Client-side drops:** ruled out. Zero boringtun decapsulation failures, zero driver inbound drops and zero rejected handshake datagrams across all instrumented runs.
  - **Client UDP receive-buffer overflow:** ruled out. The host `RcvbufErrors` counter did not change during any run.
  - **Peer DNS server:** ruled out. It answered every query within 1 ms.

## Evidence

All captures are from instrumented runs whose debug code was reverted before the fix commit. VM time ran about 25 ms ahead of the client.

1. **Raw path loss, with direction.** I pinged 300 times while capturing on the VM's ens18 from a `--net host` container. The VM saw all 300 requests and sent all 300 replies, but the client received only 276 (8% loss). Earlier samples showed 2% (2 of 100) and 6% (3 of 50) with nothing else running.
2. **A lost DNS reply traced end to end (run `dbg2-2`, post-rebind result `Ok([10.99.0.11])`).**
   - At 12:44:29.516455 the peer's wg0 received the A and AAAA queries from client tunnel ports 63851 and 56466.
   - The A reply left the container's eth0 as a 112-byte outer datagram at .517073, and the AAAA reply as 128 bytes at .517495. Both went to client endpoint port 53276.
   - The client driver received the 112-byte datagram on port 53276 (client clock 669.492606) and nothing of length 128. `resolve` returned the A answer after the 1 s exchange cap.
3. **Systematic loss after the VM NIC (run `dbg2-3`).** I matched every VM-to-client datagram captured on ens18 against a client-side log of each datagram received on the WireGuard socket. 23 of 288 never arrived (8%). For each lost 176-byte TCP echo reply, the peer's TCP resent the same datagram about 507 ms later, which happens only when the client never acknowledged it.
4. **The same loss explains other oddities in the runs.** In run `dbg-2` a TCP echo reply was lost and resent 216 ms later. In runs `dbg-1` and `dbg-2` a reconnect attempt received a peer handshake response but never completed, and the next attempt succeeded 5 s later. Both fit a lost datagram. In `dbg2-2` and `dbg2-3`, which logged every client receipt, each answered handshake reached the client and Connected within 2 ms.

## Timeline of a typical failing rebind run

1. The client connects to peers A and B. The gen1 TCP echo and UDP echo succeed (the UDP echo's 5 retries hide any loss). The gen1 lookup can already fail here, as in `dbg-4`.
2. Peer A's wg0 is deleted. The client sends probes until boringtun gives up (`CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)`), then reconnect attempts start.
3. wg0 is recreated. A reconnect attempt completes its handshake (sometimes one attempt is lost to a dropped handshake response) and the session returns to Connected.
4. The fresh TCP echo succeeds (TCP retransmits) and the fresh UDP echo succeeds (retries). Then `resolve("service.m1.test")` sends one A query and one AAAA query. If either reply falls in the 2-8% loss, the result is a single family, or `Timeout` when both are lost.

## Fix (commit `62b4d78`)

`test(interop): retry live DNS lookups that lose a reply on the lab path`, in `crates/vpn-client/tests/live_wireguard.rs`:

- I added a helper, `resolve_expecting(session, name, expected)`. It makes up to 3 lookups (`DNS_ATTEMPTS`) and retries only two outcomes: a partial answer drawn entirely from the expected addresses, or `Dns(Timeout)`. Each retry is logged to stderr. A wrong address or any other error fails immediately, so a cross-peer answer is still caught on the first lookup.
- The helper is used for every exact-answer lookup in `live_session_rebind` (gen1 service, gen2 service, gen2 TCP fallback) and `live_tunnel_dns` (service and TCP fallback on both peers). The no-reply case is unchanged and still expects `Timeout` in under 4 s.
- No library code changed and public contracts are unchanged.

## Verification

- `cargo clippy -p vpn-client-rs --all-features --all-targets -- -D warnings`: clean.
- `cargo test -p vpn-client-rs --all-features`: all pass.
- 8 consecutive `run-m1.sh rebind` runs: all passed, with `RcvbufErrors` unchanged in each. Runs 2, 5 and 7 each needed one retry, after `Err(Dns(Timeout))` for `service.m1.test`, `Ok([10.99.0.11])` for `service.m1.test`, and `Ok([fd99::21])` for `tcp.m1.test`.
- `run-m1.sh dns`: passed with no retries (`noreply_s=1.00`). The strace leak audit was clean, peer stats were udp=6/tcp=2 for A and udp=4/tcp=2 for B, and teardown and host snapshot passed.
- After the runs, `docker ps -a --filter label=vpnrs=1` on the VM is empty, as are the `vpnrs.m1=1` containers and networks and the temporary capture containers. `vpnrs-wg-peer` was not touched.

## Decision needed: retransmission in the library resolver

The library behaves as designed: one UDP exchange per server per family, capped at 1 s. The design is in `plans/261207-2359-wireguard-multi-session-hardening/phase-03-tunnel-dns.md`, and `live_tunnel_dns` asserts it ("single configured server -> ~1 s exchange cap", no-reply in under 4 s). Real tunnel paths lose packets as well, so with a single configured server, users will see the same partial or failed results that the tests saw.

- **Option A, keep the current design.** The test fix is enough for the lab. Production callers who want robustness must retry `resolve` themselves.
- **Option B, retransmit the UDP query in `exchange_udp_then_tcp`.** Resend the same query on the same socket once or twice within the 5 s overall deadline, accepting a late reply to an earlier transmission. Each send counts against the existing 16-question budget.
  - Cost: a no-reply lookup takes about 2-3 s instead of about 1 s (still under the live test's 4 s bound), and the phase-03 design statement and the no-reply comment change.
  - It needs an offline regression test in which the packet pipe drops the first reply.

I did not implement option B because it changes a documented, tested design choice. It needs a user decision.

## Unresolved questions

- Which network element drops 2-8% of packets between 10.222.1.1 and 192.168.111.1 (three routed hops), and whether lab infrastructure can fix it. The rate varied from 2% to 8% across samples.
- Whether to adopt option B (library retransmit).
