---
title: MTU 1360 step added to the lab matrix and rerun on three peers
date: 2026-12-11
summary: "New 100 MiB bulk step at MTU 1360 (PR #26); full matrix passed on kernel, wireguard-go and boringtun; wireguard-go 0.39 to 8.67 MiB/s; results in the interop report (PR #27); stale worktree and merged branches cleaned up"
---

# MTU 1360 step added to the lab matrix and rerun on three peers

## What happened

The wireguard-go investigation showed that the lab path carries 1420-byte packets, so the matrix's MTU 1420 step measures fragmentation handling as much as throughput. To make that visible on every run, `scripts/interop/run-matrix.sh` gained a 100 MiB bulk step at tunnel MTU 1360 (PR #26). That is 1420 minus 60 bytes of WireGuard over IPv4, the largest MTU whose outer datagrams pass unfragmented. The step sits between the idle step and the MTU 1280 step, and later step numbers moved up by one.

The full matrix was then run against all three peers on commit 30fe98c, one after another in the background: kernel WireGuard, wireguard-go and boringtun. It took about 70 minutes, most of it wireguard-go's 513 s MTU 1420 run plus the 200 s soak and 545 s idle step on each peer. Every step passed on every peer.

| Bulk 100 MiB | kernel | wireguard-go | boringtun |
| --- | --- | --- | --- |
| MTU 1420 | 6.06 MiB/s | 0.39 MiB/s | 5.30 MiB/s |
| MTU 1360 | 6.85 MiB/s | 8.67 MiB/s | 6.27 MiB/s |
| MTU 1280 | 7.20 MiB/s | 9.02 MiB/s | 6.12 MiB/s |
| MTU 1280, 1% loss | 3.84 MiB/s | 5.02 MiB/s | 3.38 MiB/s |

Once outer datagrams fit the path, wireguard-go goes from the slowest peer to the fastest. Kernel WireGuard and boringtun also gain 13 to 18% from MTU 1420 to 1360, a milder form of the same fragmentation cost. The results went into the M6 interop report as a dated "MTU 1360 rerun" section (PR #27), leaving the original run's record untouched.

## Decisions

- PR #26 was merged once CI was green and the kernel run had passed the new step. CI does not run the lab matrix, so a live pass on at least one peer was the bar. The wireguard-go and boringtun runs finished after the merge, also clean.
- The MTU 1420 step stays. It matches WireGuard's default and is what exposed the difference between the peers.

## Housekeeping

- Stopped a leftover background loop from earlier in the session. It was waiting on a CI run for an old phase 7 commit that would never start. That also produced a stale "PR #20 unmerged" report from the finished docs agent; PR #20 had long been merged.
- Removed the phase 7 agent worktree. Its only untracked file, the agent report, was identical to the copy on main.
- Deleted every merged branch, after checking each was an ancestor of main and that no open PR used it. That was 11 on GitHub, including `feat/fortinet` and `feat/ipsec-prototype`, and 8 local ones. Main is now the only branch on both sides.

## Lesson

`gh pr merge --delete-branch` switches the local checkout to main and pulls. Here that happened while the matrix was still reading `run-matrix.sh` from the checkout. It was harmless only because the merged file was identical. Next time, run long jobs from a separate worktree, or merge without `--delete-branch` until they finish.

## Next steps

- Still open: which element between the VM and the client drops the fragments wireguard-go creates. Finding it needs a capture with root on the VM, the client host or the router at 10.222.1.1.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.
