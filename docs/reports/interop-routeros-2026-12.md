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
| UDP at the tunnel MTU passes, one byte more is refused; 96 KiB TCP | pass | pass, [with a fitting MTU](#udp-at-the-tunnel-mtu) | pass | pass | pass |
| Host routes, addresses and DNS unchanged | pass | pass | pass | pass | pass |
| Wrong credentials refused | pass | pass | pass | pass | pass |
| Server with an untrusted certificate or another identity refused | keys | pass | pass | pass | not run |
| Refused without the opt-in, reported with it | none needed | pass | pass (PSK) | pass | offline test |
| Idle session, then traffic | pass | pass | pass | pass | pass, both IKE versions |
| WAN down for 20 s | pass | pass | pass | pass | pass |

Also: WireGuard full tunnel to the Internet, and two concurrent sessions for
WireGuard and for OpenVPN. RouterOS's pushed `redirect-gateway` was refused at the time;
since 2026-12-28 it gives a full tunnel, which reached the Internet through the router
([ADR 0006](../adr/0006-openvpn-rust-native.md#amendment-2026-12-28-full-tunnel)).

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

**A RouterOS defect. The library refuses the message, correctly.** With
`proposal-check=claim` on the RouterOS IPsec profile and an ESP lifetime there
shorter than the client's, no IKEv1 session comes up. The connection fails with
`gateway's answer does not match its authentication hash`.

| Layer | Finding |
| --- | --- |
| Protocol | No limit. RFC 2407 §4.5.4 lets a responder state its shorter lifetime in a `RESPONDER-LIFETIME` notification, and RFC 2409 §5.5 has HASH(2) cover every payload after the hash. |
| RouterOS | Its IKEv1 behaves like racoon (ipsec-tools). When it adds the notification behind the identities, in transport mode through a translator, it also has to add NAT-OA. It then overwrites the "next payload" field that announced the notification. The notification is still sent, but as trailing bytes outside the payload chain, while the hash covers it. |
| Library | No defect. A notification inside the payload chain is accepted and its lifetime is honoured. |

Decrypting the answer showed this: the chain is SA, nonce, two identities and
NAT-OA; 28 bytes follow it, which are exactly the missing notification (600 s); and
the hash matches only when those bytes are included. With `obey` nothing trails and
the hash matches. The racoon source has the same fault (`quick_r2send` and
`isakmp_add_pl_n` in `isakmp_quick.c`).

There is no workaround in the library. Accepting bytes that the payload chain does
not announce would loosen the parser of an authenticated message for one gateway
setting. On the router, keep the default `proposal-check=obey`, or use an ESP lifetime
of at least one hour, the client's.

### Two L2TP clients behind one address

**A protocol ambiguity that RouterOS does not resolve. The library offers the way
out.** When two clients behind one translator protect the same L2TP port, 1701, the
newer session connects and the older one goes silent. This was reproduced here.

| Layer | Finding |
| --- | --- |
| Protocol | In transport mode both clients have the same selector: the translator's address, UDP 1701 to 1701. RFC 3948 §5.2 describes this conflict and requires the server to handle it, by refusing the second connection or by other means. |
| RouterOS | It does neither. It accepts the second SA and sends everything for that flow to it. |
| Library | No defect. RFC 2661 §8.1 lets the client choose its port, and `local_port` does that. Two clients with different ports work at the same time, also verified here. |

This is more than an outage. The router may encrypt the first client's traffic for
the second one. That was not observed here, but the shared flow allows it. Treat
`local_port` as a security setting when clients share an address. The default stays
1701, because some servers accept only that port.

### Reconnecting to an address pool

RouterOS keeps an L2TP session, and its pool address, for a while after the IPsec SAs
under it are gone, so a client that reconnects at once gets another address. By
default that ends the session. There are two ways to deal with it:

- `accept_new_address = true` in the profile
  ([library guide](../guide/library.md#a-new-address-after-a-reconnect)).
- A fixed `remote-address` in `/ppp secret` with `only-one=yes` on the PPP profile.

The first was tested with the lab's pools moved to another range, and a second DNS
server added, while the sessions were up. The router then ended all sessions at once:

| Test | OpenVPN | IKEv2 | SSTP | L2TP, IKEv2 | L2TP, IKEv1 |
| --- | --- | --- | --- | --- | --- |
| New address accepted: one event with the old and the new address, TCP, UDP and DNS from the new one, the old one unusable | pass | pass | pass | pass | pass |
| Default: the session ends, naming the changed configuration | pass | pass | pass | pass | pass |
| Address unchanged with the option on: no event | offline | offline | offline | pass | pass |
| Reconnect refused by the router: no event, the session ends | offline | offline | offline | pass | pass |

"offline" means the shared session code is tested with a mock engine
(`crates/vpn-core/tests/session_lifecycle.rs`), not on the router for that protocol.
The host's addresses, routes and DNS were the same before and after.

## UDP at the tunnel MTU

The way from the client host to IPS-LAB carries only 1420 bytes, less than a full
1400-byte tunnel packet needs once it is encapsulated. Each end learns that from an
ICMP message that costs it one packet, and forgets it after ten minutes. The tests
allow for the lost datagrams, print how many, and then allow one retry.
`a_tunnel_mtu_that_fits_the_path_loses_nothing` shows that with `mtu = 1350` nothing
is lost, even on a path not yet learned.

**A RouterOS defect with OpenVPN over UDP.** When RouterOS itself receives that ICMP
message, its OpenVPN server ends the session (`disconnected <poll error>` in its log)
and does not tell the client. It then drops the client's data packets (`recvd P_DATA
packet, dropping`). The client notices when `ping-restart` runs out, and a rebinding
session then reconnects. This failed the MTU test whenever the router's ten minutes
had just run out, once in 24 runs over 11 minutes, and packet captures on both ends
show it. No data leaves the tunnel. Set `mtu` in the profile so that the packet and
OpenVPN's 52 bytes fit the path; the lab profiles use 1360. A UDP application that
cannot lose a datagram needs such an MTU with every protocol.

## An IKE SPI that starts with a zero byte

RouterOS 7.24.8 silently drops an IKE request on UDP port 4500 whose initiator SPI starts
with a zero byte. The four zero bytes of the non-ESP marker come right before the SPI
there. The client picked random SPIs, so one connect in 256 on average got no answer. L2TP
timed out after about 14 s, and IKEv2 connected on its second attempt after about 14 s.

Captures on both routers on 2026-12-31 show it: of 1478 IKEv2 exchanges, the four without an
answer were the four whose SPI started with zero, and VPN-LAB had received all of them. The
same recorded first message, sent again with other SPIs, gave:

| Server | First SPI byte 0 | Zero in another byte, or none |
| --- | --- | --- |
| RouterOS 7.24.8, port 4500, IKEv2 | 0 of 12 answered | 42 of 42 answered |
| RouterOS 7.24.8, port 4500, IKEv1 | 0 of 12 answered | 42 of 42 answered |
| RouterOS 7.24.8, port 500, IKEv2 | 12 of 12 answered | 42 of 42 answered |
| RouterOS 6.49.18, strongSwan 6.0.1 (two servers), Libreswan 5.2, port 4500, IKEv2 | all answered | all answered |

The client no longer picks such an SPI, or IKEv1 cookie, for a connect or a rekey. After the
change 2754 connects in a row all worked, the slowest in 0.2 s.

This probably also explains two connects that got no answer on 2026-12-22, soon after a
change to `/ip ipsec profile`. Their SPIs were not recorded.

## A login refused after a crash

The lab's L2TP profile has `only-one=yes`. A client that is killed cannot log out, so
RouterOS refuses the same user as `bad username or password` (E=691) until it drops
the old session, which took about 70 s. Its log says `user is already active`. This
is the router's policy and not a wrong password. A session that ends normally, or that
reconnects after the router dropped it, is not affected.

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
5. **L2TP: one lost packet could end a connect.** Two causes. The client sent the last
   message of an IKEv1 quick mode once, and the gateway cannot use the SA pair without
   it; the client now repeats it until ESP arrives on that pair, for at most 31 s. And
   when the client's PPP acknowledgement was lost, the gateway's repeated request, which
   may carry a new identifier (RFC 1661 §5.1), was refused as a renegotiation. The same
   request is now acknowledged again. A changed one is accepted only until
   authentication begins, and has to name the same authentication method: pppd starts over like that when its own acknowledgement was
   lost. That last case was found by reading pppd's source, not in the lab. With 5 %
   loss each way, 7 of 60 IKEv1 connects failed before. After both fixes none of 60 over
   IKEv2 failed, and of 60 over IKEv1 only the first six, for the reason
   [below](#a-login-refused-after-a-crash). Tests:
   `a_lost_confirmation_of_our_quick_mode_is_repeated`,
   `a_repeated_lcp_request_with_a_new_identifier_is_acknowledged_again`.
6. **The IPsec pre-shared key and EAP-TLS types were not exported** by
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
