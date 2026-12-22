# Accepting a new address, security review and lossy paths: delivery report

A reconnecting session can now take a new address, as an opt-in that is off by default. The independent review of the whole branch
left no open Critical, High or Medium finding. The branch is pushed, not merged, and nothing is released.

- Lab results and limits: [RouterOS interop report](../../docs/reports/interop-routeros-2026-12.md)
- Decisions: [ADR 0004](../../docs/adr/0004-engine-contract.md), [ADR 0013](../../docs/adr/0013-secure-by-default-compatibility-by-opt-in.md)

## A new address after a reconnect

- `accept_new_address` in a profile, `SessionOptions::accept_new_tunnel_config` in code.
- Address, routes, DNS servers and MTU are replaced together by building a new userspace network stack. The library creates no
  network interface and no system routes, so none can be left behind.
- The application gets one event with the old and the new configuration before the session counts as connected.
- A reconnect that fails publishes nothing: the session ends and the old stack stays closed.
- Accepted and refused changes were tested live with all five protocols. The unchanged address and the failed reconnect were
  tested live only with L2TP, and with a mock engine for the rest.

## Security review

Reviewers that had not written the code compared it with the RFCs and with the OpenVPN, strongSwan, racoon and pppd sources.

| Scope | Result |
| --- | --- |
| OpenVPN legacy keys, PPP and SSTP, IKEv2 and policy, IKEv1 and L2TP | Nothing above Low |
| Fixes made after those reviews | Two Medium, both in IKEv1: the client accepted its own messages sent back to it, and a lost confirmation stopped inbound traffic. Fixed |
| Second look at those fixes | One fix was wrong for strongSwan. Replaced |
| Loss recovery in L2TP | One High for reliability, not confidentiality: a lost acknowledgement from pppd ended the connect for good. Fixed |

These are reviews by AI agents. They do not replace the human review that `docs/security-review-scope.md` asks for.

## The two limitations

| | Protocol | RouterOS | Library |
| --- | --- | --- | --- |
| IKEv1 with `proposal-check=claim` | no limit | defect: sends bytes its payload chain does not announce | correct to refuse; no workaround |
| Several L2TP clients behind one address | ambiguous selectors, RFC 3948 §5.2 | defect: does not resolve or refuse them | no defect; a different `local_port` per client works |

## Defects found by the live tests

- One lost packet could end an L2TP connect, for two reasons in the library. Fixed.
- RouterOS ends an OpenVPN session silently when one of its own packets exceeds the path MTU. Set a fitting `mtu`.
- Twice, RouterOS or the lab's network ignored an IKEv2 connect right after a configuration change. Cause not found.

## Checks

All on commit `a744d20`, or on `10face1`, which has the same library code and one test less.

| Check | Result |
| --- | --- |
| Live tests against RouterOS 7.24.8 | 43 of 43 |
| Workspace tests | 1308 passed, 0 failed; 98 need a lab and are skipped offline |
| CI on Linux, macOS and Windows | passed; macOS on the second attempt, because GitHub had no machine for the first |
| Fuzzing in CI, 37 targets for 10 minutes each | no finding |
| Fuzzing for 30 minutes: `ikev1_message`, `ppp_chap`, `l2tp_ppp` | no finding |
| L2TP connects with 5 % loss each way | IKEv1: 7 of 60 failed before the fixes. After them 6 of 60, all refused because an aborted earlier run had left a session on the router. IKEv2: 0 of 60 after the fixes |

The loss measurement ran before the last two PPP changes; the live tests, one of them with 5 % loss, ran after them. The lab is
back at its baseline.

## Remaining risks to decide

1. **Expired CA in OpenVPN** is accepted. This is already so on `main`.
2. **No revocation check** in any protocol that uses certificates.
3. **No AES-GCM usage limit in OpenVPN** beyond the packet counter. Already so on `main`.
4. **`INITIAL_CONTACT` with EAP** is still sent, and can end another session of the same identity. Already so on `main`.
5. **Weak pre-shared keys** get no warning about their length. Every opt-in key already warns that it can be guessed offline.
6. **SSTP accepts TLS 1.2 without Extended Master Secret** on the outer connection, which still needs a valid certificate.
7. **An attacker on the path can stop IKEv1** by winning the race for every key replacement. It cannot get in.

## Not covered

- FortiGate, Windows RRAS, a live strongSwan or pppd peer for IKEv1 and L2TP, IPv6, other RouterOS versions.
- The pppd case was found by reading its source, and is tested offline only.

## Unresolved questions

1. Who does the human review before a merge to `main`?
2. Should any of the seven risks above be fixed before the merge?
