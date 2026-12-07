---
title: vpn-client-rs bootstrap implemented and verified live
date: 2026-12-07
summary: All 8 phases delivered under --advice; WireGuard userspace slice passes an 11-step live matrix against kernel WireGuard
---

# vpn-client-rs bootstrap implemented and verified live

## What happened
- Executed the 8-phase plan with kongming checkpoints after every phase: research/ADRs, workspace, vpn-core session model, smoltcp netstack, boringtun WireGuard engine, client facade + CLI proxy, live interop, docs.
- 87 offline tests pass; live matrix (11 steps) passes against Linux 5.15 kernel WireGuard in Docker on the test VM.

## Root causes found and fixed
- cargo-deny: RUSTSEC-2026-0620 (curve25519-dalek AVX-512, nightly-only) ignored with reason; not reachable via x25519.
- Loopback bulk flake: kernel UDP receive-buffer overflow (window 512 KiB vs ~93 datagrams) -> SO_RCVBUF 4 MiB + 64 KiB test window.
- Live EMSGSIZE from PMTU 1420 would kill the driver -> ICMP-driven errors are transient.
- Live throughput 0.19 MiB/s: ambient 0.6-2.8% path loss x smoltcp 0.14 hard 1 s min RTO -> pin smoltcp main rev 7de3776, set_min_rto(200 ms): 8 MiB 93 s -> 6.7 s; 100 MiB in 30-54 s.
- Netstack: 60 s stream timeout equal to max probe back-off, orphaned FIN-WAIT-2 sockets, reset reported as EOF after half-close, wall-clock smoltcp timestamps.
- Client: FIFO key file hang, Semaphore overflow panic, SIGINT race before readiness line.

## Incident
- A 4000 pps diagnostic UDP probe made the VM unreachable for ~20 min (likely a path filter). Rule: no synthetic load against the VM.

## Next steps
- Publish the repo, watch first CI run (macOS/Windows never built).
- M1 per docs/ROADMAP.md; drop the smoltcp git pin when a release ships set_min_rto.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.
