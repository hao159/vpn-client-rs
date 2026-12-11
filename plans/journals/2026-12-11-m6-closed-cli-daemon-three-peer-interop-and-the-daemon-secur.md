---
title: "M6 closed: CLI daemon, three-peer interop and the daemon security review"
date: 2026-12-11
summary: "M6 phases 2-8 merged (PRs #16-#22); daemon review fixes landed, ADR 0010 accepted"
---

# M6 closed: CLI daemon, three-peer interop and the daemon security review

## What happened

M6 (CLI, docs and profiling) closed on 2026-12-10, with phases 2-8 merged as PRs #16-#22.

- **Windows CI hang.** `vpn-client connect` started the daemon, and std's `Command` spawns with handle inheritance on, so the daemon held the caller's stdout and stderr pipes. Every CLI test that captured `connect`'s output waited for EOF forever. Stable Rust has no safe API for this. By user decision, one `SetHandleInformation` call clears the inherit flag before the spawn; it lives in the existing Windows ACL `unsafe` module, and ADR 0009 and 0010 were amended. A follow-up lint failure came from the new helper sitting after `mod tests`.
- **Lab DNS flake.** `live_session_rebind` failed in 2 of 7 runs. A debugger proved 2-8% packet loss on the path back from the VM, not a client bug. By user decision, `Session::resolve` now resends an unanswered UDP query up to twice inside the 5 s deadline, with offline tests that fail with one round.
- **Three-peer matrix.** Every step passed on kernel WireGuard, wireguard-go and boringtun-cli. Two script fixes were needed. boringtun's UAPI `last_handshake_time_sec` is the time since the handshake, not a Unix time. The key-shape scan flagged Go `go.sum` `h1:` hashes. wireguard-go's MTU 1420 bulk ran at 0.37 MiB/s (it passed; not investigated).
- **Live leak re-runs.** M1, M2, M3 and the new `audit.sh --daemon` were all clean, and the hostname-endpoint negative control was caught. One M3 run id could not be cited because its logs were lost when /tmp was cleaned, so M2 and M3 were re-run on the merged commit.
- **Daemon security review.** No other-user bypass was found. One Medium bug: a daemon whose runtime directory was deleted and recreated kept running beside the new one, then deleted the new daemon's socket, secret and pid file when it idled out.

## Decisions

- **Replaced runtime directory** (user: exit and drop sessions). `daemon.pid` is written first and serves as the ownership proof: two live processes never share a pid, and this works on Unix and Windows without a file-identity API. Cleanup removes only files the daemon still owns.
- **Lock scope** (user: per profile, not per key). The lock file is keyed by the profile name only, so `proxy --foreground` is refused for a name held from any directory.
- **Endpoint squatting** by another user is an accepted risk (denial of service only), recorded in ADR 0010 and the security model.
- **Other fixes.** In-flight requests block the idle exit, and shutdown cancels a pending connect. Bad profile names are refused in clap and in the daemon before any lock file. A failed start cleans up after itself. The pid file is 0600.
- **Memory.** Daemon RSS is about 5.8 MiB with one session and 7.9 MiB with 16, about 135 KiB per added session.

## Next steps

- Human review of the daemon (`docs/security-review-scope.md` area E) and of the Windows checks, which so far were only read and run in CI.
- Recurring macOS `vpn-ipsec` timing flakes (1 s receive timeouts on loaded runners) and the Ubuntu `fortissl_offline` LCP flake.
- The lossy element on the lab VM return path is still unidentified.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.
