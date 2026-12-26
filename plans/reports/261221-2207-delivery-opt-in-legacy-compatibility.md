# Opt-in legacy compatibility: delivery report

All five protocols now carry traffic against MikroTik RouterOS 7.24.8. The defaults did not get weaker: each old mechanism is off until one connection's own policy names it, nothing falls back, and the session reports each one it uses. The branch is not merged and nothing is released.

- Results and limits: [RouterOS interop report](../../docs/reports/interop-routeros-2026-12.md)
- Decisions: [ADR 0013](../../docs/adr/0013-secure-by-default-compatibility-by-opt-in.md)
- Work items: [plan](../261221-2207-opt-in-legacy-compatibility/plan.md)

## What the live runs found beyond the plan

- L2TP could not reconnect after RouterOS dropped the IPsec SAs. Fixed, with a regression test that fails without the fix.
- `vpn_client` did not export the IKE pre-shared key type, so an application could use it only through a profile. Fixed.
- The UDP failure at the tunnel MTU comes from a 1420-byte path between the client host and the lab, which the host learns from the first lost packet.
- RouterOS answers IKEv1 quick mode with a wrong hash under `proposal-check=claim`. The client keeps refusing it.

## Checks

Format, clippy with all features, rustdoc with warnings denied, licence check, each engine built alone, and all workspace tests pass. The new IKEv1 parser ran 5.2 million fuzz inputs in ten minutes without a finding.

## Not done

- No independent review of the new cryptographic code: IKEv1, MS-CHAPv2 and the TLS 1.0 PRF.
- No FortiGate, Windows RRAS or second RouterOS version was tested.
- IPv6 against RouterOS was not tested.

## Unresolved questions

1. A reconnect that gets another address ends the session as `Failed`. That is the documented contract, but it hurts with servers that hand out pool addresses. Keep it, or add an opt-in that accepts a new address and replaces the network stack?
2. Who reviews the new cryptographic code before a merge to `main`?
