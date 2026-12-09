# Protocol landscape: Rust options beyond WireGuard

Candidate Rust crates for OpenVPN, IKEv2/IPsec (ESP) and Fortinet SSL VPN (PPP over TLS), plus SSTP for comparison. This is a search snapshot, not an evaluation: no crate source was read, so every assessment is `[UNVERIFIED]`. Nothing here claims that any crate implements a protocol correctly or interoperates with any server.

Each table lists the top 10 crates.io search results for the term, sorted by recent downloads (crates.io API, 2026-12-07). Search matches names, keywords and descriptions, so many results are unrelated.

## openvpn

| Name | Version | Updated | Recent downloads |
| --- | --- | --- | --- |
| nlink | 0.33.0 | 2026-10-23 | 42010 |
| pktkit | 0.1.12 | 2026-11-20 | 32642 |
| nmrs | 3.5.13 | 2026-11-18 | 30681 |
| tun2proxy | 0.8.7 | 2026-10-31 | 11002 |
| tappers | 0.4.2 | 2024-11-05 | 4894 |
| openvpn-plugin | 0.4.3 | 2025-11-20 | 4576 |
| openvpn-parser | 0.6.0 | 2021-09-13 | 3042 |
| bitcoin-chacha | 0.1.19 | 2025-11-30 | 1371 |
| packet_parser | 13.4.1 | 2026-11-27 | 1197 |
| openvpn-connect | 0.1.2 | 2026-09-17 | 994 |

Assessment `[UNVERIFIED]`: no result is evidently a maintained pure-Rust OpenVPN client library exposing packet I/O. `openvpn-plugin` targets server-side plugins, `openvpn-parser` is a packet parser last updated 2021, and `openvpn-connect` (0.1.2, low downloads) needs a source review before it can be considered.

## ikev2

| Name | Version | Updated | Recent downloads |
| --- | --- | --- | --- |
| nom | 8.0.0 | 2025-01-26 | 276002710 |
| nom8 | 0.2.0 | 2022-12-27 | 609213 |
| ipsec-parser | 0.7.0 | 2021-09-13 | 144143 |
| iana-gen-shared | 0.1.0 | 2026-09-27 | 731 |
| frameassembly | 3.4.0 | 2026-12-06 | 444 |
| dsct | 0.3.2 | 2026-11-07 | 214 |
| ryke | 0.3.0 | 2026-07-16 | 62 |
| strongswan-sys | 0.1.0 | 2026-09-14 | 54 |
| qshift-egress | 0.2.0 | 2026-12-05 | 42 |
| qshift-core | 0.2.0 | 2026-12-05 | 42 |

Assessment `[UNVERIFIED]`: `ipsec-parser` parses IKEv2 and ESP messages but is not an initiator; `strongswan-sys` suggests FFI bindings to strongSwan (license and API not checked; strongSwan itself is GPL-2.0, which the license policy bans). No IKEv2 initiator crate stands out.

## ipsec

| Name | Version | Updated | Recent downloads |
| --- | --- | --- | --- |
| ipsec-parser | 0.7.0 | 2021-09-13 | 144143 |
| nlink | 0.33.0 | 2026-10-23 | 42010 |
| netlink-packet-xfrm | 0.5.1 | 2026-11-04 | 14445 |
| ripsecrets | 0.1.11 | 2025-05-27 | 7553 |
| xfrmnetlink | 0.4.1 | 2026-11-04 | 3679 |
| packet-dissector-ah | 0.6.3 | 2026-11-08 | 1836 |
| packet-dissector-esp | 0.6.3 | 2026-11-08 | 1827 |
| packet-dissector-ike | 0.6.3 | 2026-11-08 | 1789 |
| packet-dissector | 0.6.3 | 2026-11-08 | 1782 |
| pktbaffle | 0.2.0 | 2026-07-30 | 795 |

Assessment `[UNVERIFIED]`: `netlink-packet-xfrm` and `xfrmnetlink` drive the Linux kernel XFRM (IPsec) subsystem, which needs privileges and changes OS state, so they do not fit application-scoped Mode A. The `packet-dissector-*` crates appear to be parsers only. Userspace ESP would have to be built on existing AEAD crates.

## esp

| Name | Version | Updated | Recent downloads |
| --- | --- | --- | --- |
| getrandom | 0.4.4 | 2026-12-07 | 959540265 |
| critical-section | 1.2.0 | 2026-06-09 | 60441044 |
| codespan-reporting | 0.13.1 | 2025-10-22 | 47428246 |
| rstar | 0.14.0 | 2026-11-01 | 20038427 |
| typespec_client_core | 1.1.0 | 2026-11-06 | 8713866 |
| typespec | 1.1.0 | 2026-11-06 | 8712302 |
| typespec_macros | 1.0.0 | 2026-05-12 | 8673526 |
| platforms | 4.4.1 | 2026-12-04 | 7058187 |
| codespan | 0.13.1 | 2025-10-22 | 4252156 |
| lance-namespace-reqwest-client | 0.13.0 | 2026-09-14 | 3092434 |

Assessment `[UNVERIFIED]`: the term mostly matches unrelated crates (ESP32 targets, substring hits). None of the results is an IPsec ESP implementation.

## fortinet

| Name | Version | Updated | Recent downloads |
| --- | --- | --- | --- |
| radius-tokio | 0.1.0 | 2026-05-27 | 2476 |
| wafrift-detect | 0.3.1 | 2026-06-10 | 475 |
| prismtty | 1.6.9 | 2026-12-04 | 251 |
| rneter | 0.5.3 | 2026-10-16 | 212 |
| anyconnect-sys | 0.1.2 | 2026-12-07 | 98 |
| sootmark-fwlogs | 0.1.0 | 2026-10-08 | 79 |
| pktana-core | 0.6.0 | 2026-07-20 | 49 |
| rauto | 0.5.3 | 2026-10-16 | 45 |
| anyconnect | 0.1.2 | 2026-12-07 | 44 |
| xpc-sys | 1.0.0 | 2025-06-04 | 30 |

Assessment: no Fortinet SSL VPN client crate appears (confirmed again on 2026-12-08; the protocol is described in the [Fortinet protocol notes](fortinet-protocol-notes.md)). `anyconnect` / `anyconnect-sys` (0.1.2, very new, low downloads) relate to Cisco AnyConnect, likely as FFI; they need a license and source review before any consideration.

## ppp

| Name | Version | Updated | Recent downloads |
| --- | --- | --- | --- |
| ppp | 2.3.0 | 2025-02-14 | 1602099 |
| markdown-ppp | 2.12.0 | 2026-09-10 | 48545 |
| nmrs | 3.5.13 | 2026-11-18 | 30681 |
| networkmanager | 0.5.0 | 2025-06-26 | 8562 |
| ppproto | 0.2.1 | 2024-11-14 | 3642 |
| cobs2 | 0.1.4 | 2024-06-23 | 3575 |
| packet-dissector-ppp | 0.6.3 | 2026-11-08 | 2032 |
| embassy-net-ppp | 0.3.0 | 2026-03-20 | 1888 |
| packet-dissector | 0.6.3 | 2026-11-08 | 1782 |
| sidereon | 4.3.0 | 2026-12-03 | 1701 |

Assessment: `ppproto` 0.2.1 was read on 2026-12-08 and cannot be used for Fortinet SSL VPN: only its HDLC serial type is public, and its LCP sends ACCM and rejects MRU and Magic-Number. The `ppp` crate is unrelated to the network protocol. `vpn-fortissl` writes LCP and IPCP by hand; see the [Fortinet protocol notes](fortinet-protocol-notes.md) and [ADR 0008](../adr/0008-fortinet.md).

## sstp

| Name | Version | Updated | Recent downloads |
| --- | --- | --- | --- |
| sstp | 0.2.2 | 2022-01-04 | 8 |
| easyeditor | 1.6.6 | 2026-02-16 | 2 |

Assessment `[UNVERIFIED]`: `sstp` is unmaintained since 2022 with almost no downloads; SSTP is out of scope for the roadmap.

## Packet-based observation

OpenVPN (data channel), IKEv2/ESP and Fortinet SSL VPN (PPP over TLS, after PPP decapsulation) all carry IP packets. The packet-channel engine contract in ADR 0004 therefore covers them: each future engine yields and consumes IP packets, and the userspace TCP stack over smoltcp (`vpn-netstack`) is shared by all of them. This is a design observation, not a tested property.

## Reference implementations

- [openfortivpn](https://github.com/adrienverge/openfortivpn) (C, GPL-3.0): a Fortinet SSL VPN client. Study its protocol behaviour only (portal login, PPP-over-TLS framing); never copy its code, because GPL-3.0 is incompatible with the workspace license policy.

## Sources

- `curl -s -A vpn-client-rs-research "https://crates.io/api/v1/crates?q=<term>&per_page=10&sort=recent-downloads" | jq -r '.crates[] | "\(.name) \(.max_stable_version // .max_version) \(.updated_at[:10]) \(.recent_downloads)"'` for terms `openvpn`, `ikev2`, `ipsec`, `esp`, `fortinet`, `ppp`, `sstp`, run 2026-12-07.
- `docs/master-prompt.md` §3 and §9 (reference list and protocol roadmap).
