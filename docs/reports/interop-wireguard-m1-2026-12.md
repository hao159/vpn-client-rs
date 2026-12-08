# WireGuard M1 interop report — 2026-12-08 UTC

The Linux live matrix passed from a non-root client against run-owned Docker peers on the kernel WireGuard lab. This is local evidence, not a GitHub Actions result. Scope and exit criteria: [M1 plan](../../plans/261207-2359-wireguard-multi-session-hardening/plan.md).

| Gate | Observed result |
| --- | --- |
| Overlapping CIDRs | Both sessions used the same inner endpoint on separate peers. A received four marked payloads, B received 14, with no cross-delivery. Disconnecting A did not interrupt B. |
| Session UDP | All three echo cases passed, including source endpoint and payload checks. |
| Tunnel DNS | The two peers gave distinct A and AAAA answers for the same names. Peer A counted six UDP and two TCP queries, peer B four UDP and two TCP. The no-reply test passed. The prebuilt executable's network trace showed no host DNS activity and only the two expected outer WireGuard endpoints. |
| Session rebinding | The failed-rekey expiry branch fired while A was down. The test observed fenced admission before the controller restored A. A authenticated a fresh tunnel under the same session ID; old handles failed and fresh TCP, UDP and DNS worked. B completed 218 round trips across the outage. |
| Default rekey and idle | Rekey soak: 2,001 verified round trips, client handshake at 120.3 s and peer handshake 81 s before soak end. Idle: expiry at 540.0 s, with a fresh handshake on the next send at 560.0 s. These are observations from one run, not performance comparisons. |
| Isolation and cleanup | Fixture teardown and key leak check passed. The before/after host network snapshots were identical. |

The first live attempt passed the DNS test and trace but stopped at a Python syntax error in the peer counter verifier. After fixing the fixture, its parser passed against both captured peer counter files, and the full [live runner](../../scripts/interop/run-m1.sh) completed with exit 0. No Rust source changed between the two runs.

Local verification passed: DNS packet pipe (8 tests), core lifecycle (13), façade unit and multi-session (13), and the WireGuard restart regression (1). Workspace fmt, clippy with warnings denied, all-feature tests, mock-only build and all four cargo-deny checks passed.

Evidence was collected on a working tree based on `4833df5`. The pre/post live input digest matched (`c8c4a9c0cef61d65df4982a22ba2378b8841241c0b65c7dce70f6bbe0f81baea`). When retained locally, the live summary is under `target/interop-m1/m1-omp-20261208045931-186143/`; offline and runner logs are under `target/m1-verification/`. Raw traces and lab settings are not published.

## Reviewed revision

Review restored the default handshake behavior, closed cancellation and generation-publication races, and tightened UDP teardown and DNS timeout, query count and TCP reset handling. The Linux overlap, UDP, DNS and rebind cases passed again on the reviewed sources, with teardown and unchanged host snapshots in each case. The formatter, Clippy, mock-only build, focused netstack, lifecycle, façade, DNS and WireGuard tests passed. The reviewed live input digest matched before and after (`4ad04b92cddd0dfe38c11767204918e99ee147b6e7b5d691a78194122f91e168`); local logs are under `target/m1-verification/m1-reviewed-20261208064538-186143/`. The rekey and idle observations above are from the earlier full run.

[GitHub Actions run 48005537708](https://github.com/hao159/vpn-client-rs/actions/runs/48005537708) passed Linux, macOS, Windows and `deny` on implementation commit `ab844ec`. Live interop on non-Linux clients and against other peer implementations remains unverified.
