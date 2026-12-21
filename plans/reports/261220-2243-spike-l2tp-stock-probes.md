# Spike: L2TP/IPsec stock probes

Date: 2026-12-20. Plan: [L2TP/IPsec production I/O](../261221-0455-l2tp-ipsec-production-io/plan.md), phase 1.
Probes ran on the throwaway branch `spike/l2tp-stock-probes` inside the existing
offline L2TP guest (`scripts/interop/l2tp/run.sh --guest`). That branch is never merged.

## Peer versions (Task 1.1)

Debian trixie guest image, as `dpkg-query` reports inside the guest:

strongswan-charon 6.0.1-6+deb13u9
xl2tpd 1.3.18-1+b1
ppp 2.5.2-1+1
kernel 6.12.122+deb13-amd64 (from `uname -r`; the kernel is extracted, not installed as a package)

- `pppd --version`: `pppd version 2.5.2`.
- `strings pppd | grep -c -i eap-tls`: **53**. Debian's pppd has EAP-TLS compiled in, so
  no upstream rebuild is needed.
- The unmodified baseline guest run (both scripted passes and the xl2tpd checksum
  diagnostic) passed on the same image.

## Driver probe: M7 driver with a transport child (Task 1.2)

Spike changes:
- The first child was negotiated with the existing transport offer, which carries
  `USE_TRANSPORT_MODE` and the single-host selectors 192.0.2.4/32 UDP/45020 ↔
  192.0.2.5/32 UDP/1701, and no CP request.
- The resulting IKE SA and ESP SA were then handed to the unmodified `driver::run` loop.
- A process flag switched ESP to next header 17 (UDP) and skipped the IP packet filters.
- `rekey.rs` added `USE_TRANSPORT_MODE` to the CREATE_CHILD_SA requests and answers.

The guest ran stock strongSwan 6.0.1 with kernel XFRM, child `rekey_time = 20s` and IKE
`rekey_time = 45s`. A `socat` UDP echo listened on 192.0.2.5:1701. The client sent one
datagram every 250 ms for 120 s.

| Stage | Result | First error |
|---|---|---|
| IKE_AUTH with transport child (strongSwan echoed `USE_TRANSPORT_MODE`) | pass | none |
| Child installed in kernel XFRM, transport mode | pass | none |
| UDP echo over ESP transport | pass | none |
| Gateway CHILD rekey 1 (driver as responder, transport notify echoed) | pass | none |
| Gateway CHILD rekey 2 and later (6 in total, 7 children installed) | pass | none |
| Gateway IKE rekey (2 in 120 s; child carried over) | pass | none |
| Client IKE DELETE on cancel, acknowledged; IKE and XFRM state removed, policy restored | pass | none |

Echo counts per 10 s window: 40 in every window from 0 to 110 s. In total, 480 of the
481 datagrams were echoed; the last one was still in flight when the probe stopped.
strongSwan logged none of NO_PROPOSAL_CHOSEN, TS_UNACCEPTABLE, "not using transport mode",
"unable to install", retransmits or DPD failures.

The gateway's rekey requests carry `N(REKEY_SA) N(USE_TRANSP) SA No KE TSi TSr`, and its
IKE rekey carries `SA No KE`. The driver's answers echo the selectors and the transport
notify. Conclusion: the M7 driver already handles a transport-mode child against stock
strongSwan once its ESP payload type and the CREATE_CHILD_SA mode notify follow the
child's mode. Client-initiated CHILD rekey was not exercised by this probe; phase 2
covers it in tests and phase 5 in the guest.

## Stock PPP probe: unmodified xl2tpd and pppd (Task 1.3)

Spike changes:
- The client got the three approved tolerances:
  - checksum 0 accepted in `esp/transport.rs`;
  - EAP-Success id equal to the last id or last+1;
  - TLS 1.2 beside 1.3 in `vpn-ppp-eap`, with the RFC 5216 exporter label `client EAP encryption`.
- The existing `connect_l2tp_lab` consumer test was pointed at the unmodified Debian
  `xl2tpd` LNS with `pppoptfile`.
- pppd ran with `require-eap`, `name auth.test`, `ms-dns 198.51.100.1`, `noccp`,
  `mtu/mru 1024` and `lcp-echo-interval 2`, plus an `eaptls-server` entry and certificates
  from the guest CA.
- `dnsmasq` and `socat` served DNS and the UDP/TCP echo on the PPP address.

| Stage | Result | Evidence or first error |
|---|---|---|
| SCCRP (xl2tpd sends UDP checksum 0, accepted inside ESP) | pass | xl2tpd: "Connection established to 192.0.2.4 45020" |
| ICCN / call established | pass | xl2tpd: "Call established ... Serial: 1" |
| LCP | pass | We Config-Reject pppd's `asyncmap`, `pcomp` and `accomp`; pppd re-requests `mru 1024 auth eap magic`, and we Ack it |
| EAP-TLS | pass | pppd logs "Setting max protocol version to 0x303"; the client sees TLS 1.2 negotiated; mutual certificate verification |
| EAP-Success | pass | pppd sends Success with id = last response id + 1 in every run, including 255 → 0 in one run; the tolerance accepted it |
| IPCP | pass (with `novj`) | Without `novj`, the client fails: pppd's ConfReq carries VJ compression (option 2) before the address, and the strict address-only parser ends setup with "L2TP PPP setup failed" |
| Data echo (UDP, then DNS after 6.5 s idle, then TCP) | pass (IPv6CP dropped) | pppd sends IPV6CP ConfReq (protocol 0x8057) after IPCP; the lab client ends the link with "non-IPv4 PPP after IPCP". With the frame dropped, all data checks pass |
| StopCCN and IKE DELETE | pass | xl2tpd: "control_finish: Connection closed"; pppd: "Modem hangup"; IKE and XFRM state removed, policy restored |

Other observations:
- pppd logs "Error in OpenSSL config file /etc/ppp/openssl.cnf at line 33" and continues.
  This is harmless.
- In the two runs where the client ended the link early, xl2tpd logged
  `udp_xmit failed ... Operation not permitted`. Those were its plaintext retransmissions
  after the child was gone, which the guest's block policy refused as intended.
- Client LCP echo replies carry magic 0, and pppd accepted them.

Neither finding is a stock incompatibility. Both are ordinary RFC 1661 behaviors the
client lacks:
1. IPCP must Configure-Reject options it does not support, VJ (option 2) included,
   instead of failing. Phase 3 Task 3.3 has to cover this in addition to DNS 129/131.
   Phase 5 must run pppd **without** `novj`.
2. IPV6CP (0x8057) and other unknown protocols need an LCP Protocol-Reject. Phase 3
   Task 3.2 already plans this.

Conclusion: stock PPP reachable with the three tolerances

### pppd with `max-tls-version 1.3`

This was one extra run, to settle the plan's unverified pppd claims. pppd's default
maximum is TLS 1.2: its man page says so, and it logs `0x303`. With `max-tls-version 1.3`:
- pppd negotiates TLS 1.3 ("Finished: TLS 1.3 experimental") and exports with
  `EXPORTER_EAP_TLS_Key_Material`.
- It sends **no** protected success indication (the 0x00 application byte of RFC 9190 §2.1.1).
- After the client's final empty response it sends EAP-Success with id = last + 1.

The client never sees the protected success indication, so it refuses the Success with
"L2TP PPP authentication failed". It fails closed, after the IKE DELETE is acknowledged
and the state is cleaned up.

Settled claims:
- **Success id:** pppd 2.5.2 increments the Success id. Confirmed in every run.
- **TLS version:** its default maximum is TLS 1.2. Confirmed.
- **TLS 1.3 protected success:** pppd does not send the protected-success byte under
  TLS 1.3. Confirmed.

A pppd that an operator has configured for TLS 1.3 therefore stays refused. That
matches the planned `tls13_without_protected_success_is_rejected_under_any_policy`.

## Driver probe, client-initiated rekey (Task 1.2 re-run)

kongming's phase checkpoint asked for this before the spike branch is deleted. Changes
from the first run:
- strongSwan `rekey_time = 1h` for both the child and the IKE SA, so it never initiated;
- client lifetimes `Lifetimes::fixed(15 s, 40 s)`.

Everything else was the same.

| Stage | Result | First error |
|---|---|---|
| Client CHILD rekey (driver as initiator, `N(REKEY_SA) N(USE_TRANSP) SA No KE TSi TSr`) | pass | none |
| strongSwan answers with `N(USE_TRANSP)` and the same selectors (7 rekeys, 8 children installed) | pass | none |
| Client IKE rekey (2, child moved) | pass | none |
| Old CHILD and IKE SA DELETEs sent by the client and acknowledged | pass | none |
| UDP echo across all rekeys (40 per 10 s window, 480 of 481) | pass | none |

As before, strongSwan logged no refusal, retransmit or "not using transport mode". The
IKE and XFRM state were removed and the policy restored. With both runs together, the
transport child has met stock strongSwan in both rekey roles, for CHILD and IKE SAs.
Not covered:
- rekey collisions;
- DPD;
- the production IKE_AUTH handshake (both runs used the lab handshake).

Phase 2 covers these in tests and phase 5 in the guest.
