# Architecture decision records

| ADR | Summary |
| --- | --- |
| [0001 Workspace layout](0001-workspace-layout.md) | Five crates (`vpn-core`, `vpn-netstack`, `vpn-wireguard`, `vpn-client` published as `vpn-client-rs`, `vpn-cli`); no empty protocol crates. |
| [0002 WireGuard via boringtun](0002-wireguard-boringtun.md) | boringtun 0.7.1 sans-IO `Tunn`, no boringtun types in public APIs, defguard_boringtun as the fallback. |
| [0003 smoltcp userspace stack](0003-smoltcp-userspace-stack.md) | smoltcp 0.14, one stack task per session, shared state behind a mutex never held across `.await`. |
| [0004 Engine contract](0004-engine-contract.md) | `connect` returns tunnel config, a bounded IP-packet channel and a driver task; registry = `ConnectConfig` + features + `protocols()`. |
| [0005 Profiles and credentials](0005-profiles-and-credentials.md) | Public TOML profiles; keys only in separate `0600` files, never in CLI args or env vars. |
