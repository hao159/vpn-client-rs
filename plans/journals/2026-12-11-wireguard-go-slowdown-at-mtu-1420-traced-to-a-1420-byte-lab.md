---
title: wireguard-go slowdown at MTU 1420 traced to a 1420-byte lab path
date: 2026-12-11
summary: "Lab path MTU is 1420; wireguard-go fragments 1480-byte datagrams locally and the fragments are lost; MTU 1360 restores 7.64 MiB/s; docs updated in PR #24 with a daemon race test fix"
---

# wireguard-go slowdown at MTU 1420 traced to a 1420-byte lab path

## What happened

The M6 interop matrix showed wireguard-go at 0.37 MiB/s for the 100 MiB bulk run at tunnel MTU 1420, against 7.19 MiB/s at MTU 1280 on the same peer. The report had called it "not investigated". It reproduced every time: four runs at MTU 1420 gave 0.37 to 0.42 MiB/s.

## Root cause

The lab path between the client host (192.168.111.202) and the VM (10.222.1.115) carries at most 1420-byte IP packets in both directions. Don't-fragment pings pass at 1420 and fail at 1421, and the VM's route cache holds mtu 1420. At tunnel MTU 1420 a full-size packet becomes a 1480-byte outer UDP datagram (60 bytes of WireGuard overhead over IPv4), which does not fit.

The two peers handle the oversize differently. A capture inside the peer container showed it:

- Kernel WireGuard sends 1480-byte datagrams whole with don't-fragment off, and the router fragments them in transit.
- wireguard-go uses an ordinary Linux UDP socket (IP_PMTUDISC_WANT). Its first oversized datagrams go out with don't-fragment set, and router 10.222.1.1 replies "need to frag (mtu 1420)". After that the peer's host splits every full-size datagram into two fragments itself.

nstat counters from a 10 MiB run:

- The wireguard-go peer created 15,332 fragments and resent 1,945 TCP segments (about 25%).
- The kernel peer created none and resent 42.

Losing either fragment loses the packet, and these fragments die far more often than the path's usual 2 to 8% loss would explain. The decisive check: wireguard-go at MTU 1360 (outer exactly 1420) ran at 7.64 MiB/s. The client's own oversized datagrams toward the peer were reassembled on the VM with no failures, so the client is not at fault.

## Changes (PR #24, merged as d199368)

- The interop report now explains the cause with the evidence, in place of "not investigated".
- The troubleshooting guide now covers sizing `mtu` from the path MTU: probe with `ping -M do -s <size>`, add 28 to get the path MTU, then subtract 60 for IPv4 or 80 for IPv6. It also names very low throughput with an otherwise working tunnel as a symptom.
- The matrix's MTU 1420 step stays as it is. It matches WireGuard's default and exposes how each peer handles a smaller path.

## A CI surprise on a docs PR

The first CI run failed `of_two_daemons_racing_on_one_directory_exactly_one_survives` on Ubuntu with NotRunning.

- The cause was the earlier change that makes the daemon write its pid file first, as proof that it owns the directory. Since then the pid file appears before the endpoint is bound, and the test treated the pid file as a readiness signal.
- I briefly suspected a real race in which two starting daemons overwrite and delete each other's pid and secret files. Reading the code ruled it out: the exclusive `daemon.lock` taken before `serve` makes the loser exit before it writes anything.
- The fix was in the test only. It now retries `control::open` until the survivor listens, as real clients already do. It passed 8 repeats locally and CI was green.

Lesson: when the startup order changes, check tests that use a startup file as a readiness signal.

## Next steps

- Still unknown: which element between the VM and the client drops the fragments wireguard-go creates. Finding it needs a capture with root on the VM, the client host or the router at 10.222.1.1.
- Optionally, add an MTU 1360 run to the lab matrix so it also measures every peer on a path it fits.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.
