---
phase: 3
title: "Tunnel DNS"
status: completed
priority: P1
effort: 10h
dependencies: [2]
---

# Phase 3: Tunnel DNS

## Goal

Resolve names with the DNS server IPs already carried by [profiles](../../crates/vpn-client/src/profile.rs) and [`TunnelConfig`](../../crates/vpn-core/src/tunnel.rs). Keep `tcp_connect(SocketAddr)` unchanged. Use `hickory-proto` 0.26.4 or newer compatible patch, `default-features = false, features = ["std"]`, [wire codec only](https://docs.rs/hickory-proto/0.26.4/hickory_proto/op/struct.Message.html). Version 0.26.4 fixes the [question-count allocation issue](https://github.com/hickory-dns/hickory-dns/security/advisories/GHSA-jwf5-j4q9-4jj8); prove the actual lockfile graph with cargo-deny. A stock resolver is rejected because its normal transport and configuration can use the host.

## Files

- Modify `Cargo.toml`, `Cargo.lock`, `crates/vpn-client/Cargo.toml` (Hickory, OS randomness, explicit mock feature for the integration fixture), and `crates/vpn-client/src/{lib,error,session}.rs`; create `crates/vpn-client/src/dns.rs` and `crates/vpn-client/tests/tunnel_dns.rs`. Add a one-shot TCP ownership path in `crates/vpn-netstack/src/tcp.rs` that aborts and promptly releases admission on every result without changing normal stream drop semantics.
- Extend `m1-fixture.sh`, `run-m1.sh`, `live_wireguard.rs`; create `scripts/interop/m1-dns-peer.py` for deterministic live UDP/TCP DNS behavior, bound only to the peer’s tunnel address.

## Tasks & acceptance

<!-- Red team: temporary TCP ownership, complete decoding, resolver eligibility and deadline evidence -->

- [x] Expose async `Session::resolve(&str) -> Result<Vec<IpAddr>, Error>` and typed DNS errors. Encode absolute names without search suffixes; ask A and AAAA independently over the configured ordered, deduplicated, routable **unicast** DNS IPs on port 53. Transport eligibility depends on the stack’s matching local family and tunnel route, not the requested record type. No eligible server returns a typed error before sending. Use fresh random 16-bit IDs and UDP local ports. No host resolver, public defaults, cache, referral chasing or implicit fallback. Leave the outer WireGuard endpoint lookup unchanged.
- [x] Match exact remote IP/port, concrete local bind and single echoed name/type/class, transaction ID, QR and opcode; require complete decoder consumption of both UDP datagrams and TCP bodies. Classic UDP uses 512 bytes. Drop malformed/unmatched packets and local receive truncation; only a validated on-wire `TC` triggers one TCP attempt at the same server via the same stack. Use a two-byte length, exact prefix/body (12..=65,535 bytes), full parse, matching reply and no TCP `TC`. The one-shot guard owns each temporary TCP socket from allocation through completion: cancellation before the socket is returned and successful responses with no peer FIN must both release admission.
- [x] Carry an absolute 5 s deadline across both address families while keeping completed results; cap UDP and TCP exchanges at 1 s each or the remaining time. Bound work to eight CNAME hops, sixteen question attempts per family and 32 discarded UDP packets per exchange. After handling valid truncation, classify the full RCODE first: only NOERROR can yield addresses. Follow reachable IN CNAMEs in Answer by owner, with bounded follow-up; reject loops/conflicts and ignore unrelated records. Distinguish NXDOMAIN, terminal NODATA, unsupported referrals and operational failure. Fail over only to eligible configured servers, restarting at the original name. Return deduplicated addresses in stable order if either family succeeds.
- [x] In a real in-process packet pipe test, assert A and AAAA over the same IPv4 resolver, reject wrong source/ID/question and trailing UDP bytes with or without `TC`, validate UDP→TCP, split frames/EOF, CNAMEs, referral and failure-with-answer handling, and preserve A when AAAA burns the overall budget. Prove bounded repeated timeout/cancellation and repeated successful fallback against a peer that leaves TCP open. Live: use both overlapping peers with distinct answers for the same `.test` name, a name forcing TCP with fixture-side protocol counts, and a no-reply case. Preflight Python in the peer and `strace` on the client; trace only the prebuilt test executable with `strace -f -e trace=network`, using numeric outer endpoint addresses in **all** traced profiles. Assert no host DNS sockets and unchanged host snapshots.

## Verification

- `ak host gate --max-wait 0 -- cargo test -p vpn-client-rs --all-features --test tunnel_dns`
- `ak host gate --max-wait 0 -- cargo build -p vpn-client-rs --no-default-features --features mock`
- `ak host gate --max-wait 0 -- cargo deny check` (use the existing advisory DB refresh route if it is missing; do not waive findings).
- `ak host gate --max-wait 0 -- bash scripts/interop/run-m1.sh dns` from the non-root Linux client against the lab VM; `live_tunnel_dns --ignored --exact` must show both DNS paths, distinct peer answers, bounded no-reply behavior and unchanged host state.

Evidence: all eight packet pipe tests and the DNS case of the [M1 live matrix](../../docs/reports/interop-wireguard-m1-2026-12.md) passed, including the trace, both peers' transport counts, and the unchanged host snapshot.

**Risk / rollback:** Length-delimited TCP input is still untrusted. Enforce frame and time bounds and release temporary sockets on every failure. If a patched Hickory graph violates MSRV or the existing dependency policy, stop at the dependency gate; do not silently lower the version or weaken policy.
