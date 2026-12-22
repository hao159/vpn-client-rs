# Interop: MikroTik RouterOS 7.24.8 (2026-12-22)

All five protocols carry traffic between the library and RouterOS 7.24.8.
WireGuard and IKEv2 with EAP do so with the default policy. OpenVPN, SSTP and
L2TP need [legacy opt-ins](../guide/profiles.md#legacy-compatibility), because
RouterOS has nothing stronger there.

Setup, provisioning and reproduction: [RouterOS lab README](../../scripts/interop/routeros/README.md).
Tests: [`crates/vpn-client/tests/routeros_lab.rs`](../../crates/vpn-client/tests/routeros_lab.rs).

The client reaches VPN-LAB through IPS-LAB, which masquerades it and forwards the
ports, so every run crosses address translation on both sides. A row passes only
when data crossed the tunnel. A handshake alone does not count. No certificate or
identity check was turned off in any run.

## Summary

| Protocol | Library vs RouterOS | Opt-ins needed | Reference client vs RouterOS |
| --- | --- | --- | --- |
| WireGuard | **pass** | none | wireguard-go: pass, with and without PSK |
| OpenVPN (UDP) | **pass** | `openvpn-tls12-without-ems`, `openvpn-tls1-prf-data-keys` | OpenVPN 2.6.14: pass on UDP and TCP |
| IKEv2, EAP-MSCHAPv2 (RADIUS) | **pass** | none | strongSwan 6: pass |
| IKEv2, EAP-TLS (RADIUS) | **pass** | none | strongSwan 6: pass |
| IKEv2, pre-shared key | **pass** | `ike-preshared-key` | not run |
| SSTP | **pass** | `ppp-mschapv2` | sstpc + pppd MS-CHAPv2: pass |
| L2TP over IKEv2 transport mode | **pass** | `ike-preshared-key`, `ppp-mschapv2` | not run |
| L2TP over IKEv1 transport mode | **pass** | `ikev1`, `ike-preshared-key`, `ppp-mschapv2` | not run |

An earlier run on the same day, before the maintainer's decisions, passed only
WireGuard. The decisions are in [ADR 0013](../adr/0013-secure-by-default-compatibility-by-opt-in.md).

## Test matrix

TCP, UDP and HTTP go to the LAN target 172.30.50.10. DNS resolves
`target.vpnrs.test` through the tunnel, and the test reads the target's dnsmasq
log to confirm that the query arrived from the tunnel address.

| Test | WireGuard | OpenVPN | IKEv2 | SSTP | L2TP |
| --- | --- | --- | --- | --- | --- |
| TCP, UDP, HTTP and DNS through the tunnel | pass | pass | pass | pass | pass, both IKE versions |
| UDP at the tunnel MTU passes, one byte more is refused; 96 KiB TCP | pass | pass | pass | pass | pass |
| Host routes, addresses and DNS unchanged | pass | pass | pass | pass | pass |
| Wrong credentials refused | pass | pass | pass | pass | pass |
| Server with an untrusted certificate or another identity refused | keys | pass | pass | pass | not run |
| Refused without the opt-in, reported with it | none needed | pass | pass (PSK) | pass | offline test |
| Idle session, then traffic | pass | pass | pass | pass | pass, both IKE versions |
| WAN down for 20 s | pass | pass | pass | pass | pass |

Also: WireGuard full tunnel to the Internet, and two concurrent sessions for
WireGuard and for OpenVPN. RouterOS's pushed `redirect-gateway` is refused by
design ([ADR 0006](../adr/0006-openvpn-rust-native.md)).

### All protocols at once

Six sessions at once: WireGuard, OpenVPN, IKEv2, SSTP, L2TP over IKEv2 and L2TP
over IKEv1.

| Test | Result |
| --- | --- |
| Rekey under traffic, 150 s: WireGuard after two minutes, OpenVPN every 40 s, ESP every minute | pass: about 140 TCP echoes per session without a failure, at most 1 datagram lost, no reconnect, every ESP SA replaced |
| Client-started IKEv2 rekey, 65 s: ESP every 20 s, IKE SA after 45 s | pass: every ESP and IKE SA replaced, no failed echo |
| 5 % packet loss each way, while connecting and during 10 rounds of 32 KiB per session | pass: 295 packets dropped, no failed transfer, no reconnect |
| WAN down for 20 s | pass: traffic returns within about 4 s of the link |
| WAN down for 55 s with 10 s dead peer detection, IPsec sessions only | pass: each gives the gateway up, reconnects, and carries traffic within about 6 s of the link |
| RouterOS drops all IPsec SAs and PPP sessions | pass: every session except WireGuard, which has none to drop, reconnects within about a second |

## What RouterOS supports

- **OpenVPN.** TLS 1.2 without the Extended Master Secret, whatever `tls-version`
  says. Its push reply names no cipher and no key derivation, so the data keys
  come from the TLS 1.0 PRF. It reads the old OCC `cipher` option and does not
  negotiate data ciphers.
- **IKEv2.** No AES-GCM for the IKE SA, though it has it for ESP. It answered an
  offer of AES-GCM alone with `INVALID_SYNTAX` (its log: `mandatory transform missing`)
  instead of `NO_PROPOSAL_CHOSEN`. With the default offer it now selects
  AES-CBC-256, HMAC-SHA2-256 and ECP-256 for IKE, and AES-GCM-256 for ESP. As a
  responder it authenticates EAP only through RADIUS. It keeps an IKE SA past its
  lifetime, so only the client replaces it.
- **PPP.** PAP, CHAP, MS-CHAPv1 and MS-CHAPv2. `authentication=eap` is a syntax
  error for SSTP and L2TP. The library speaks only MS-CHAPv2 of these.
- **SSTP.** RSA cipher suites only, so the lab gives it an RSA-3072 certificate.
  Port 443 on VPN-LAB belongs to RouterOS's reverse proxy, so SSTP uses 4443.
- **L2TP.** `use-ipsec` builds an IKEv1 peer with a pre-shared key. An IKEv2 peer
  with a transport-mode policy template for UDP works too, set up by hand.
- **IKEv1.** It takes main mode on UDP port 4500 from the first message. It stays
  silent when the pre-shared key is wrong.

### IKEv1 limitation: `proposal-check=claim`

With `proposal-check=claim` on the RouterOS IPsec profile, and a lifetime there
shorter than the client's, no IKEv1 session comes up. RouterOS then adds an empty
`RESPONDER-LIFETIME` notification to its quick mode answer, and the answer's
authentication hash does not match its content. None of the variants tried
explains the hash, so this looks like a RouterOS defect. The client ignores the
answer and the connection fails with `gateway's answer does not match its
authentication hash`. Accepting it would mean accepting unauthenticated keys.
Keep the default, `proposal-check=obey`, which works.

### Two L2TP clients behind one address

RouterOS sees every client behind one translator at one address. When two of them
protect the same L2TP port, 1701, the newer session connects and the older one
goes silent. This was reproduced here. Give each client its own `local_port`.

### Reconnecting to an address pool

A reconnect that negotiates another address ends the session as `Failed`
([library guide](../guide/library.md#events-state-and-rebinding)). RouterOS keeps an
L2TP session, and its pool address, for a while after the IPsec SAs under it are
gone, so a client that reconnects at once gets another address. Give each user a
fixed `remote-address` in `/ppp secret` and set `only-one=yes` on the PPP profile,
as the lab does.

## UDP at the tunnel MTU

An earlier run lost a datagram at this step once, and later runs did not. The
cause is the path, not the library. The way from the client host to IPS-LAB
carries only 1420 bytes. The host learns that from an ICMP message when the first
large packet is lost, and forgets it after ten minutes. A run that started with an
empty cache lost datagrams, and a run soon after another did not.

The tests now allow losses while the path MTU is learned, print how many, and
allow one retry afterwards. `a_tunnel_mtu_that_fits_the_path_loses_nothing` shows
the other half: with `mtu = 1350` nothing is lost, even on a path not yet learned.
A UDP application that cannot lose a datagram needs a tunnel MTU that fits the path.

## Library defects found and fixed

1. **OpenVPN: a reset acknowledged by a separate ACK never pinned the session.**
   RouterOS answers the client's `HARD_RESET_CLIENT_V2` with a
   `HARD_RESET_SERVER_V2` that carries no ACK, followed by a separate `ACK_V1`.
   The client pinned the server session only on a reset that carried the ACK,
   so it dropped both packets as foreign and the connect hung until the timeout.
   Now the first packet that acknowledges the client's reset pins the session:
   the reset carrying the ACK, or a bare `ACK_V1`. Tests:
   `reset_acknowledged_by_a_separate_ack_pins_the_session` and
   `ack_that_does_not_acknowledge_our_reset_does_not_pin` in
   `crates/vpn-openvpn/src/control/tests.rs`.
2. **SSTP: a server without EAP produced an unexplained failure.** The client
   returned the generic `SSTP TLS, binding or PPP negotiation failed`, and it
   also failed on an LCP Terminate-Request instead of acknowledging it. It now
   Naks a non-EAP Authentication-Protocol, acknowledges Terminate-Request
   (RFC 1661 §5.5), and reports the missing EAP. Tests:
   `mschap_only_peer_is_naked_with_eap_and_refused_clearly` and
   `peer_repeating_a_non_eap_protocol_is_refused_as_unsupported` in
   `crates/vpn-sstp/tests/eap_link.rs`. RouterOS's status line `HTTP/1.1 200`
   has no reason phrase; a regression test
   (`routeros_status_line_without_a_reason_opens_the_call`) confirms the client
   already accepts it.
3. **EAP-TLS: FreeRADIUS repeats the TLS message length in every fragment.** The
   peer refused the second fragment. RFC 5216 does not forbid that; the peer now
   accepts it when the length is the same.
4. **L2TP: a message for an earlier tunnel ended the new connection.** After
   RouterOS lost the IPsec SAs, it still sent messages for the old L2TP tunnel to
   the same address and port. The reconnecting client took the first one as a fatal
   error, on every attempt. It now drops messages for other tunnels. Test:
   `messages_for_an_earlier_tunnel_do_not_disturb_the_setup` in
   `crates/vpn-ipsec/src/l2tp_session/tests.rs`.
5. **The IPsec pre-shared key and EAP-TLS types were not exported** by
   `vpn_client`, so only a profile could use them. They are now.

## Router configuration changes

All lab objects are tagged `vpnrs:` or named `vpnrs-`, and
[cleanup.rsc](../../scripts/interop/routeros/cleanup.rsc) removes them. Both
routers were exported before the first change. Changes outside that tag:

- IPS-LAB: a management rule for SSH and WinBox from the client subnet, added
  because the user's equivalent rule was missing.
- VPN-LAB: a LAN masquerade rule and `/ip ssh forwarding-enabled=local`, so the
  target could install packages and be reached by SSH jump.
- VPN-LAB: the L2TP server is enabled with `use-ipsec=no`. Cleanup disables it.
- VPN-LAB: the lab RADIUS entry is placed ahead of a pre-existing entry for
  service `ipsec`. The pre-existing entry is unchanged.
- RADIUS server: EAP module replaced, marked blocks in `clients.conf` and
  `authorize`, backup archive kept on the server.

The tests change three things for their own duration and put them back even when
they fail: `pppoe-wan` is disabled, the lab's IPsec lifetimes are shortened, and
IPS-LAB drops a share of the VPN packets.

## Not covered

- Any RouterOS version other than 7.24.8, and RouterOS on real hardware.
- IPv6, inside or outside the tunnels.
- IKEv1 gateways that refuse a first message on port 4500.
- OpenVPN over TCP: the library supports UDP only.
