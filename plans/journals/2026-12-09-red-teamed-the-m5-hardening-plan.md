---
title: Red-teamed the M5 hardening plan
date: 2026-12-09
summary: Four-lens red team found the fuzz crate would not build and the leak audit relied on unreachable test peers; 15 merged findings applied
---

# Red-teamed the M5 hardening plan

## What happened
Four reviewers (security, failure modes, assumptions, scope) reviewed plans/261209-0421-m5-hardening-and-release and returned 35 findings, merged into 15 (2 Critical, 7 High, 6 Medium). All accepted.

## Key corrections
- A fuzz crate with its own workspace loses the root smoltcp git patch and would not compile vpn-netstack; it now copies the patch, commits its lockfile and runs its own cargo deny.
- The OpenVPN and IPsec test peers are cfg(test) and pub(crate); the leak audit now runs the existing in-crate engine tests under strace, one process per test, with exact-endpoint rules and a negative control per rule.
- The existing `testing` feature is reused instead of a new `internal-api` feature.
- No maintained Windows ACL crate exists (last releases 2021); the user chose one scoped unsafe module on windows-sys.
- The repo is public with private vulnerability reporting off, so crash reproducers and findings stay private until fixed; release.yml dropped in favour of a manual gh release after approval.

## Next steps
Implement starting with phase 1; ask the owner to enable private vulnerability reporting before phase 6.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.
