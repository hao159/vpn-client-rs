# Checklist for the human security review

A person must review the parts below before a stable release. They were written and reviewed by AI only. The order is by the damage a mistake would do.

Range: `git log main..test/routeros-interop-lab -- crates`. IPsec is by far the largest part, with about 12,400 added lines in `src` including its tests.

## 1. Who is trusted

| Where | Question | Commits |
| --- | --- | --- |
| `crates/vpn-trust/src/lib.rs`, `der.rs` | Can any certificate pass that a normal web client would refuse? Can a supplied revocation list go unused? Is the hand-written DER walk safe on any input? | `6bfe13f`, `bcda5c1`, `e77d217`, `53a4efd` |
| `gateway` and `pem` in `crates/vpn-client/src/profile/files.rs` | Can a damaged list in a CA file of a profile go unnoticed? | `53a4efd` |
| `crates/vpn-ipsec/src/verifier.rs` | Does the certificate have to name the configured gateway on every path? Is any signature checked over data the attacker chose? | `8b77811`, `6bfe13f` |
| `crates/vpn-openvpn/src/tls.rs` | Can a password be sent before the server's name is checked? | `c2b382e` |
| `crates/vpn-ppp-eap/src` | Is the EAP-TLS server checked before the client answers? | `59a9e85`, `79c237f`, `835185c` |

## 2. Keys and hand-written cryptography

| Where | Question | Commits |
| --- | --- | --- |
| `crates/vpn-ipsec/src/ikev1/` | Key derivation, hashes, replay of messages, the Diffie-Hellman value checks | `a9d1582`, `81ec38d`, `a00c2fb`, `2bfba6e` |
| AES-CBC with HMAC in `crates/vpn-ipsec/src` | Is the tag verified in constant time before anything is decrypted? | `f781820` |
| `crates/vpn-ipsec/src/legacy_sig.rs` | Is the SHA-1 login signature reachable only through its opt-in? | `e607744` |
| `crates/vpn-openvpn/src/legacy_keys.rs` | The TLS 1.0 key derivation, used only by an opt-in | `55eb304` |
| `crates/vpn-openvpn/src/data.rs` | Replay window, key change, key limits | `c2b382e`, `202d3ca`, `4a5220f` |

## 3. Opt-ins

| Where | Question | Commits |
| --- | --- | --- |
| `SecurityPolicy` in `crates/vpn-core/src` | Can a weak mechanism be used without its own opt-in, or without a warning? | `e607744`, `6772709` |
| Profile loading in `crates/vpn-client/src/profile` | Does every security setting of a file reach the engine, and is an unknown one refused? | `e607744`, `bcda5c1` |

## 4. Reconnecting

| Where | Question | Commits |
| --- | --- | --- |
| `crates/vpn-core/src/session.rs`, `recovery.rs` | Is a refused login ever repeated under a `RecoveryPolicy`? Do limits hold against a server that accepts and drops? | `3a3c8b4`, `d3d71fb`, `33b2027` |
| `establish_child` and `unproven` in `crates/vpn-ipsec/src/handshake.rs` | Which refusals are final, and can a forged one end a recovery more easily than intended? | `33b2027`, `020d665`, `53a4efd` |
| The same | Can a packet leave outside the tunnel between two tunnels? | `dad124b`, `a5e5cb8` |
| Error mapping in every engine | Is each `Rejected`, `AuthenticationFailed` and `TunnelLost` right? | `d3d71fb`, `33b2027` |

## 5. Untrusted input

| Where | Question | Commits |
| --- | --- | --- |
| `crates/vpn-openvpn/src/link.rs` | TCP framing, memory bounds, fairness against a flood | `c2b382e`, `202d3ca` |
| `crates/vpn-netstack/src/reassembly.rs` | Overlapping fragments, memory bound | `3e15d89` |
| `crates/vpn-netstack/src/udp.rs`, `stack.rs` | Memory per UDP socket, fairness of the stack task | `e422ad9`, `935a4a9` |
| `reseed` in `crates/vpn-netstack/src/stack.rs` | Is every sequence number drawn from a seed of its own? Does replacing the interface lose anything? | `5360cb6` |
| `is_inside` in `crates/vpn-client/src/profile.rs` | Can a profile name a password file outside its directory, on Windows too? | `90ae489` |
| `crates/vpn-l2tp/src` | Parsers for L2TP, LCP and IPCP | `24727c3`, `3b60a4d`, `8720fdc`, `20464fb`, `22f2aeb` |

## What helps the reviewer

- [Security model](../../docs/SECURITY_MODEL.md): each threat, the defence and the tests that show it.
- [Risk register](261222-1935-risk-register.md): what was accepted, and why.
- The AI reports: [trust store](261222-1850-security-review-trust-store.md), [reconnecting](261222-1850-security-review-reconnect.md), [OpenVPN over TCP](261222-1850-security-review-openvpn-tcp.md), [review of the fixes](261222-1915-security-rereview-fixes.md). [review of the late fixes](261222-2100-security-review-late-fixes.md). `53a4efd` and `935a4a9` answer that last report and were not reviewed again.
- Fuzz targets in `fuzz/`.

## Sign-off

| Part | Reviewer | Commit | Date | Result |
| --- | --- | --- | --- | --- |
| 1. Trust | | | | |
| 2. Keys | | | | |
| 3. Opt-ins | | | | |
| 4. Reconnecting | | | | |
| 5. Input | | | | |
