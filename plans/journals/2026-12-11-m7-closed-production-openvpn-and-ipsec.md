---
title: "M7 closed: production OpenVPN and IPsec"
date: 2026-12-11
summary: "All 12 M7 phases merged in one day; the lab found one IPsec rekey bug and the security review six fixable issues, none High"
---

# M7 closed: production OpenVPN and IPsec

## What happened

M7 ran from plan to close on 2026-12-11, in PRs #29 to #47. The OpenVPN track (renegotiation, tls-crypt/tls-auth, user auth and failover) and the IPsec track (responder and initiator rekey) ran in parallel worktrees after the rebinding phase, then profiles, the `.ovpn` importer, the daemon prompt relay, the lab runs and the security review ran in sequence.

## What the lab taught us

- **The only live client bug was in IPsec.** The CHILD rekey offer named only the IKE SA's group. strongSwan matches proposals before it looks at the key share, so a gateway with another PFS group answered `NO_PROPOSAL_CHOSEN`, and the tunnel dropped about 22 s later. Offline tests could not catch it because our own responder logic accepted the offer. Fixed in PR #43 by offering every supported group, KEi's first.
- **The keep-the-old-key decision held against a real server.** OpenVPN 2.6.23 keeps the old key after an unanswered renegotiation. When it retires it, it restarts the client silently, so the client only notices through its 60 s ping timeout. The stock client behaves the same way.
- **A flaky test was not a timing problem.** The relay log test failed on Windows because tracing caches whether a callsite is enabled process-wide: a parallel test thread with no subscriber could disable the line for every thread. Raising the sleep did not help (6 of 10 still failed); keeping a second dispatcher alive did.

## What the review taught us

- Without a static key, the OpenVPN control channel is only as strong as its session ids, which travel in the clear. A single injected record on the current key used to end the whole session, not just the tunnel; it now loses the tunnel and reconnects. tls-crypt remains the real fix, and the docs say so.
- Session rebinding needs a backoff on success too, not only on failure: a hostile server that accepts and then drops each tunnel otherwise gets a handshake per round trip, with the kept password resent each time.
- The user accepted that an imported `auth-user-pass` file still supplies the username; the importer prints it.

## Left open

- Human review of the M7 areas in `docs/security-review-scope.md`, questions 8 to 10.
- M4's live steps and the `v0.1.0` tag still wait for a FortiGate licence.
