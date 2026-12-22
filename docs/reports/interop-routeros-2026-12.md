# Interop: MikroTik RouterOS 7.24.8 (2026-12-22)

Live runs of the library and of reference clients against two RouterOS 7.24.8
CHR routers, with FreeRADIUS 3.2 for IKEv2 EAP. Setup, provisioning and
reproduction: [RouterOS lab README](../../scripts/interop/routeros/README.md).
Tests: [`crates/vpn-client/tests/routeros_lab.rs`](../../crates/vpn-client/tests/routeros_lab.rs).

The client host reaches VPN-LAB through IPS-LAB, which masquerades it, so every
run crosses one NAT. A row passes only when data crossed the tunnel. A handshake
alone does not count.

## Summary

| Protocol | Library vs RouterOS | Reference client vs RouterOS | Blocker class |
| --- | --- | --- | --- |
| WireGuard | **pass**, 7 of 7 tests | wireguard-go: pass, with and without PSK | none |
| OpenVPN | **fail**: TLS 1.2 without EMS refused | OpenVPN 2.6.14: pass on UDP and TCP | library policy ([ADR 0006](../adr/0006-openvpn-rust-native.md)), RouterOS limitation |
| IKEv2 + EAP-MSCHAPv2 (RADIUS) | **fail** with the default offer; diagnostic pass with `fortigate_compat` | strongSwan 6: pass | RouterOS limitation, library offer policy |
| IKEv2 + EAP-TLS (RADIUS) | not supported by the library (EAP-MSCHAPv2 only) | strongSwan 6: pass; rogue and expired client certificates refused | library scope |
| SSTP | **refused clearly**: RouterOS has no PPP EAP | sstpc + pppd MS-CHAPv2: pass | RouterOS limitation, library scope |
| L2TP/IPsec | not run, see [L2TP analysis](#l2tp-analysis) | not run | RouterOS limitation, library scope |

## Test matrix

TCP, UDP and HTTP go to the LAN target 172.30.50.10. DNS resolves
`target.vpnrs.test` through the tunnel. The DNS check also reads the target's
dnsmasq log to confirm the query arrived from the tunnel address.

### WireGuard: library

| Test | Result |
| --- | --- |
| Split tunnel: TCP, UDP, HTTP, DNS through the tunnel; 1.1.1.1 and an IPv6 address not routed; UDP at MTU−28 passes and MTU−27 is refused; 96 KiB TCP bulk; host routes, DNS and interfaces unchanged before, during and after | pass |
| Full tunnel (`0.0.0.0/0`): HTTP to 1.1.1.1 and DNS for a public name, with a conntrack entry from the tunnel address on VPN-LAB | pass |
| Preshared key, DNS through the tunnel | pass |
| Wrong PSK, unknown client key: refused within 25 s | pass |
| Two concurrent sessions | pass |
| Keepalive: the router counts ≥ 64 bytes from an idle peer in 40 s | pass |
| PPPoE WAN down for 20 s: traffic fails during the outage and recovers afterwards | pass |

### OpenVPN: library

Every test fails at the TLS handshake:

```text
handshake failed: tls: peer is incompatible: ExtendedMasterSecretExtensionRequired (before the server was authenticated)
```

RouterOS negotiates TLS 1.2 (ECDHE-ECDSA-AES256-GCM-SHA384) without the
Extended Master Secret extension, whatever `tls-version` is set to. Its push
reply has no `key-derivation tls-ekm`, so it derives data keys with the TLS 1.0
PRF. ADR 0006 refuses both, so the refusal is the intended behavior. The tests
stay in the suite: they describe the interop the library would need. The
refusal comes before the client sends a password.

The lab found one library defect on the way (fixed, see [Library defects](#library-defects-found-and-fixed)).

The reference OpenVPN 2.6.14 client passes TCP, UDP, HTTP and DNS over UDP and
over TCP. It needs `cipher AES-256-GCM`, because RouterOS reads the legacy OCC
`cipher` option and does not negotiate data ciphers.

### IKEv2: library

With the default offer, IKE_SA_INIT fails with `INVALID_SYNTAX`. The RouterOS
log says `mandatory transform missing`. Two RouterOS properties combine here:

- RouterOS offers no AES-GCM for the IKE SA. It does for ESP.
- It rejects a proposal that carries only an AEAD cipher and no integrity
  transform as malformed, instead of answering `NO_PROPOSAL_CHOSEN`. RFC 7296
  §3.3.3 makes the integrity transform optional with an AEAD cipher.

The library's default IKE offer is AES-GCM only ([ADR 0007](../adr/0007-ipsec-rust-native.md)).
`fortigate_compat` ([ADR 0008](../adr/0008-fortinet.md)) adds AES-CBC with
HMAC-SHA2 as a second proposal, and RouterOS then selects
AES-CBC-256/HMAC-SHA2-256/PRF-SHA256/ECP-256 for IKE and AES-GCM-256 for ESP.
`fortigate_compat` also accepts RSA-SHA1 AUTH, which this ECDSA gateway does not
use. These runs are a **diagnostic only, not a pass**:

| Test (diagnostic profiles) | Result |
| --- | --- |
| Split tunnel: same checks as WireGuard | pass in 4 of 5 runs; the first run failed once at the UDP-at-MTU step, not reproduced since |
| Wrong EAP password, gateway certificate from another CA, wrong gateway identity: refused with `EAP-Failure`, `gateway certificate is not issued by the profile CA`, `gateway IDr does not match` | pass |
| Idle 45 s, then traffic | pass |
| PPPoE WAN down for 20 s | pass: the session survived without a reconnect |

The strongSwan reference client passes TCP, UDP, HTTP and DNS with
EAP-MSCHAPv2 and with EAP-TLS, both through RouterOS `eap-radius`. A client
certificate from a rogue CA and an expired one are refused: FreeRADIUS logs
`unknown CA` and `certificate has expired`. The RADIUS server alone, checked
with `eapol_test`, passes all five cases: MSCHAPv2 good and wrong password,
EAP-TLS good, rogue and expired.

RouterOS identities with `auth-method=eap` fail with `only EAP client supported`:
as a responder, RouterOS authenticates EAP only through RADIUS.

### SSTP: library

The library requires mutual EAP-TLS inside PPP. RouterOS's SSTP server offers
PAP, CHAP, MS-CHAPv1 and MS-CHAPv2 only; `authentication=eap` is a syntax error.
The client now Naks the MS-CHAPv2 Authentication-Protocol option with EAP and
ends with a clear refusal:

```text
connection rejected: SSTP gateway offers no EAP authentication; this client requires EAP-TLS
```

The test `sstp::eap_tls_only_client_refuses_an_mschap_only_server` checks that
the attempt fails within 25 s without a session. The reference sstpc client
with MS-CHAPv2 passes TCP, UDP, HTTP and DNS.

RouterOS's SSTP server offers RSA cipher suites only (`aes256-sha`,
`aes256-gcm-sha384`), so the lab gives it an RSA-3072 certificate. Port 443 on
VPN-LAB belongs to the RouterOS reverse-proxy service, so SSTP listens on 4443.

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

## L2TP analysis

The library's L2TP path ([ADR 0012](../adr/0012-l2tp-ipsec-production.md)) is
IKEv2 transport mode with a certificate, then PPP with mutual EAP-TLS, with no
NAT between client and gateway. Checked against VPN-LAB:

| Layer | Library | RouterOS 7.24.8 | Can it meet? |
| --- | --- | --- | --- |
| IPsec | IKEv2, transport mode, certificate | `use-ipsec` builds an IKEv1 main-mode PSK peer. A manual IKEv2 peer with a transport-mode policy for UDP/1701 is possible. | Only with a manual IKEv2 policy, and then the same IKE cipher blocker as IKEv2 above. |
| PPP authentication | EAP-TLS only | PAP, CHAP, MS-CHAPv1, MS-CHAPv2 (`authentication=eap` is a syntax error) | **No.** Same blocker as SSTP. |
| NAT | refused by design (NAT detection must match) | the lab path crosses IPS-LAB's masquerade | Only on a path without NAT. |

The PPP authentication mismatch is the hard limit. It is a RouterOS limitation,
not a defect in either side. L2TP against RouterOS needs, in this order:

1. PPP MS-CHAPv2 in the client: the same decision as SSTP MS-CHAPv2.
2. The IKEv2 IKE-SA cipher decision below, if a manual IKEv2 transport policy is used.
3. Or IKEv1 with PSK, the RouterOS default for L2TP/IPsec, which is a legacy
   roadmap item.
4. NAT traversal for the transport-mode child, which ADR 0012 rules out.

## Open decisions

These would change accepted ADRs, so they wait for the maintainer.

1. **IKEv2 IKE-SA ciphers.** RFC 8247 lists AES-CBC with HMAC-SHA2-256 as MUST
   for IKEv2, and RouterOS has nothing else for the IKE SA. Options: keep the
   AES-GCM-only default (RouterOS stays unsupported); add AES-CBC/HMAC-SHA2 as a
   separate opt-in that does not also accept RSA-SHA1 AUTH; or add it to the
   default offer after AES-GCM.
2. **OpenVPN TLS 1.2 without EMS and the TLS 1.0 PRF.** RouterOS needs both.
   ADR 0006 refused them because, without EMS, the TLS 1.2 exporter is not
   bound to the full handshake (RFC 7627). Options: keep the refusal (RouterOS
   stays unsupported), or add an explicit per-profile legacy opt-in.
3. **PPP MS-CHAPv2 for SSTP (and later L2TP).** RouterOS offers nothing
   stronger. MS-CHAPv2 inside the server-authenticated TLS tunnel is how
   Windows clients use SSTP, but the library deliberately uses mutual EAP-TLS
   with SSTP crypto binding. Options: keep EAP-TLS only, or add MS-CHAPv2 as an
   opt-in.

## Router configuration changes

All lab objects are tagged `vpnrs:` or named `vpnrs-`, and
[cleanup.rsc](../../scripts/interop/routeros/cleanup.rsc) removes them. Both
routers were exported before the first change. Changes outside that tag:

- IPS-LAB: a management rule for SSH and WinBox from the client subnet, added
  because the user's equivalent rule was missing.
- VPN-LAB: a LAN masquerade rule and `/ip ssh forwarding-enabled=local`, so the
  target could install packages and be reached by SSH jump.
- VPN-LAB: the lab RADIUS entry is placed ahead of a pre-existing entry for
  service `ipsec`. The pre-existing entry is unchanged.
- RADIUS server: EAP module replaced, marked blocks in `clients.conf` and
  `authorize`, backup archive kept on the server.
