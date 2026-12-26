# Security hardening and release readiness

Status: done, except for what is blocked here: a human security review, real macOS and Windows machines, FortiGate, Libreswan with certificates. Branch `test/routeros-interop-lab`. No merge to `main`, no release, no publish.

## Outcome

A state that can be called a release candidate on evidence: every known risk decided, a second
independent review, one reconnect policy, OpenVPN over TCP, wider interop, a 24 hour soak,
repeatable benchmarks, and scripts for what cannot be tested here.

## Constraints

- No change that breaks the public API as it is on this branch.
- Certificate, host name and identity checks stay on. SHA-1 and MD5 services stay refused. No automatic downgrade.
- Lab limits: no change to the production router, Pi-hole, Proxmox, VM resources or FortiGate; no Docker on servers.
- AnyConnect DTLS and login: design proposal only.
- An AI review is not a professional audit.

## Decisions

| Topic | Decision |
| --- | --- |
| Revocation | CRLs from the caller, in the same PEM bundle as the CA, enforced for the whole chain. Unknown status or a stale CRL refuses the peer. No CRL means no check, as before. No online CRL or OCSP fetch: it would send requests outside the tunnel before it is up. OCSP stapling: rationale in the ADR |
| Expired CA | Refused in every protocol, at each connect |
| OpenVPN AES-GCM | Renegotiate before 2^36 blocks and packets per key, end the tunnel at the limit |
| `INITIAL_CONTACT` with EAP | Kept: without it a reconnect can get another address. Documented |
| Weak pre-shared keys | Warning event |
| SSTP without EMS | Accepted: no resumption, no exported keys, server certificate verified. Documented |
| IKEv1 on-path denial of service | Accepted: inherent, opt-in protocol |
| OpenVPN TCP | `tcp://host:port` in `remotes`; plain `host:port` stays UDP |
| Reconnect | New `RecoveryPolicy` passed to a new connect method; `connect` never reconnects, `connect_rebinding` keeps its behaviour |
| Orderly SSTP disconnect | Final by default; a policy option reconnects, with full authentication again |
| Certificate failures in OpenVPN | Terminal, no longer retried |

## Work

| # | Part | Depends on | State |
| --- | --- | --- | --- |
| 1 | Shared trust store: CRL, CA validity, all TLS and IKE verifiers | | done; reviewed three times |
| 2 | OpenVPN TCP, AES-GCM limit, error classes | | done |
| 3 | Reconnect policy, events, SSTP option, profile keys | | done |
| 4 | Lab: TCP servers, Libreswan certificates, stock L2TP client, RouterOS 6 EAP, reprovision of all seven | | done; Libreswan certificates blocked |
| 5 | Live tests for 1 to 4 | 1 to 4 | done |
| 6 | Independent review, fixes, review of the fixes | 1 to 3 | done by AI; a human review is open |
| 7 | Benchmarks and the cause of the slower OpenVPN and WireGuard | 2 | done |
| 8 | Full validation run and CI | 5, 6 | done; last CI run on `3712bf9` |
| 9 | 24 hour soak in steps 11, 16, 32, 64 with faults and cleanup check | 8 | the run of 2026-12-23 failed 3 of 9 checks and found two library errors, both fixed; the [run on the fixed code](../reports/261225-0524-stability-24h.md) passed all 9 |
| 10 | Desktop scripts, AnyConnect proposal, reports, checklist, readiness | | done; desktop runs blocked |

Benchmarks run before the soak: both load the same one-CPU servers.

## Acceptance

Each deliverable of the request exists and states what was run, on which commit, and what was not.
A soak without a cleanup check does not count as passed.
