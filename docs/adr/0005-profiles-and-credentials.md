# ADR 0005: Profiles and credentials

## Status

Accepted, 2026-12-07

## Context

The CLI and examples need named connection profiles. WireGuard profiles carry a private key and an optional preshared key. Secrets must never appear in CLI arguments (visible in process listings), environment variables (inherited by child processes, often logged), logs, error messages or git. Omnitun stores some protocol keys inline in its profile file (`docs/research/omnitun.md`), which makes the profile file itself a secret.

## Decision

- A profile is a TOML file holding public metadata only: endpoint, peer public key, addresses, allowed IPs, MTU, keepalive.
- The private key and the preshared key live in separate files referenced from the profile by path.
- On unix, key files must have mode `0600`; a looser mode is rejected at load time.
- Secrets are never accepted as CLI arguments or environment variables.

## Consequences

- Profiles can be shared, reviewed and committed without leaking keys.
- Users manage two or three files per profile instead of one.
- Key loading has to handle file-system races and permissions carefully; the exact checks are defined in the implementation phase.

## Alternatives considered

- Keys inline in the TOML profile: one file, but the whole profile becomes secret and is easy to leak.
- Keys in environment variables or CLI arguments: leak through process listings, shell history and child processes.
- OS keychains: platform-specific; can be added later behind the same file-reference boundary.
