# vpn-client-rs guide

How to build, configure and run vpn-client-rs, and how to use it as a library. The project is experimental, and its current release is a beta; what is verified, and against which servers, is in [PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md).

| Page | For |
| --- | --- |
| [install.md](install.md) | Toolchain, building the CLI, the library as a git dependency, feature flags and their stability |
| [profiles.md](profiles.md) | The WireGuard, OpenVPN, IPsec and SSTP profile formats, file-permission rules on each OS, refusal messages |
| [cli.md](cli.md) | Every `vpn-client` subcommand and flag, exit codes, `status --json`, the per-user daemon, `proxy` safety |
| [library.md](library.md) | Connecting from Rust: a configuration from a profile or in code, TCP, UDP, DNS, events, rebinding, interactive authentication, timeouts, many sessions |
| [troubleshooting.md](troubleshooting.md) | Handshake timeouts, permission refusals, DNS, MTU, daemon problems, collecting logs safely |

To try a real macOS, Windows or Linux machine, with network changes and sleep: [test-on-a-real-machine.md](test-on-a-real-machine.md).

Maintainers with a lab: [debian-interop-lab.md](debian-interop-lab.md) sets up seven stock VPN servers and runs the live tests; the [RRAS report](../reports/interop-windows-rras-2026-12.md#reproduce) does the same for Windows Server.

Design records live next to this guide: [ARCHITECTURE](../ARCHITECTURE.md), [SECURITY_MODEL](../SECURITY_MODEL.md) and the [ADRs](../adr/). The API reference is the rustdoc, built locally with `cargo doc --workspace --all-features --no-deps --open`.

Each page ends with the commit its commands were last checked on.

---

Checked on Linux at commit `ff62b37`: the `cargo doc` command above (run without `--open`).
