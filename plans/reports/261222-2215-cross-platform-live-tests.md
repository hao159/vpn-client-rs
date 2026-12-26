# Live tests on macOS and Windows

The library carried traffic with stock servers on macOS 26 and Windows Server 2025 in GitHub's virtual machines. What only a real machine shows, a network change and sleep, is **BLOCKED**: there is no macOS or Windows machine here. A script and a guide are ready for the owner.

## Status

| Topic | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Compile, unit and offline tests | pass | pass, CI | pass, CI |
| Traffic with stock WireGuard, OpenVPN and strongSwan servers | pass | pass, [run 51234970063](https://github.com/hao159/vpn-client-rs/actions/runs/51234970063) | pass, the same run |
| Network lost, another network, sleep | not run on a real machine; faults in a namespace pass | **BLOCKED** | **BLOCKED** |
| The command line client on a real desktop | pass, without the network change | **BLOCKED** | **BLOCKED** |
| SSTP and L2TP with stock servers | pass | not tested | not tested |
| The Debian and RouterOS lab | pass | not tested | not tested |

A pass in CI's compile and unit tests is not counted as live evidence.

## Topics of the request that do not apply

The library runs in user space. On no system does it create a tunnel interface, a route or a DNS entry, and it needs no administrator rights. Tests of tunnel creation, system routing, system DNS and full tunnel therefore have nothing to test. The script checks instead that interfaces, routes and DNS of the system stay exactly as they were. Split tunnel is the only mode: a program is in the tunnel if it uses the library, the proxy or a port forward.

## What the owner can do

Follow [Test on a real machine](../../docs/guide/test-on-a-real-machine.md) on one Mac and one Windows computer. It takes about ten minutes a profile and writes `desktop-live-result.json` without addresses, names or keys. The script passed on Linux with WireGuard and IKEv2, with the questions about the network skipped. It has never run on macOS or Windows.
