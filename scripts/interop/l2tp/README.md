# Isolated L2TP/IPsec transport lab

The non-default **l2tp-lab** feature exposes a bounded
`VpnClient::connect_l2tp_lab` for this offline Linux guest only. Both the
kernel boot marker and lab environment must match before opening a socket.
It cannot register a generic L2TP profile, select a different endpoint or
change the ordinary IPsec tunnel. Three levels of evidence remain separate:

1. **Loopback:** a synthetic authenticated IKE exchange derives both ESP
   associations. Real connected UDP sockets carry protected L2TP, mutual
   PPP EAP-TLS, IPCP, IPv4 UDP/TCP, DNS and stop. A separate socket test deliberately loses the
   first marked IKE renewal, checks byte-identical retry, ignores delayed
   old ESP and confirms traffic on fresh keys. No third-party implementation.
2. **Stock IPsec + scripted LNS:** a Linux guest runs the distribution
   strongSwan and a test peer behind kernel XFRM, without xl2tpd. It confirms
   ICCN and negotiates mutual EAP-TLS 1.3 and IPCP. Two userspace stacks
   must echo random 996-byte UDP and 4096-byte TCP payloads byte-for-byte
   through the public session. Between UDP and TCP, the client idles
   for 6.5 s, then resolves **echo.test** through the protected session
   (peer-pinned DNS **policy**, not an IPCP DNS option). The peer requires
   both directions of LCP echo. IPCP must supply 198.51.100.2 to .1;
   the userspace /32 route and 1024-byte MTU are checked before traffic.
   Two fresh calls test explicit disconnect and parent cancellation
   respectively, including admission fencing, protected StopCCN and IKE
   DELETE acknowledgements. This is manual re-establishment, not automatic
   rebinding. In the second call, after UDP and before the idle interval,
   the caller explicitly requests one PFS (ECP-256) CHILD_SA rotation.
   Data is paused until the original selectors, explicit transport mode,
   fresh SPIs and acknowledged old-child DELETE have been verified.
   The guest must then carry DNS and TCP under the replacement child.
   Selectors are exact UDP/45020 to UDP/1701.
3. **Negative diagnostic with unmodified xl2tpd:** a new authenticated
   transport child carries SCCRQ and the initial reply. The client must
   reject an authenticated SCCRP with the right ports and tunnel ID but
   **no IPv4 UDP checksum**, stay in the initial state and acknowledge IKE
   teardown. [xl2tpd sets SO_NO_CHECK](https://github.com/xelerance/xl2tpd/blob/master/network.c#L52-L56).
   A timeout, generic drop or unexpected acceptance fails this diagnostic.
   This is **not** successful stock L2TP call establishment or stock PPP.

The guest is x86-64, software-emulated (TCG), with no NIC, no host mounts
or host devices passed through. Its only network is a guest-local veth pair
and network namespace with no default route. The guest blocks unprotected
L2TP, generates temporary PKI and test credentials after boot, runs the
client unprivileged and checks IKE and kernel state removal and policy restoration on all three passes.
The host starts only a non-root, read-only, network-disabled container with
all capabilities dropped. Lab output is limited to stage markers; no guest
keys or packet captures are downloaded.

## Reproduce

On a clean, non-root Linux x86-64 runner, with the pinned Rust toolchain,
Python 3, iproute2 and a local Docker daemon for the guest:

```sh
cargo fetch --locked
bash scripts/interop/l2tp/run.sh --preflight  # loopback only, no Docker
bash scripts/interop/l2tp/run.sh --guest      # includes all three guest passes
```

Fetching crates and building the image require network access; the guest
does not. A successful guest run requires all exact preflights,
four distinct child installations (one replacement), three cleanup checks, the final guest
marker and unchanged host routes/addresses/resolver/TUN snapshot.

The guest uses kernel XFRM because [strongSwan's userspace IPsec backend](https://github.com/strongswan/strongswan/blob/6.0.1/src/libipsec/ipsec_sa.c#L300-L304)
does not support transport mode. No stock PPP interoperability is asserted:
the test client requires the EAP Success identifier to match the preceding
response ([RFC 3748 §4.2](https://www.rfc-editor.org/rfc/rfc3748#section-4.2));
[pppd's authenticator](https://github.com/ppp-project/ppp/blob/v2.5.2/pppd/eap.c#L293-L316)
increments it. There is no fallback to a weaker PPP method.

Explicit limits: IPv4 with two exact endpoints, single short exchange
(30 seconds, 1024 packets), no automatic rekey or IKE DPD scheduling, no IP address
translation, no host route/DNS installation, no IKEv1, no vendor VM.
This guest session is not production L2TP. [LCP echo](https://www.rfc-editor.org/rfc/rfc1661#section-5.8)
has a separate 64-frame send cap. An idle link uses a 5 s probe interval;
three unanswered probes fail closed. Neither echo nor data extends the
parent deadline. Only one caller-initiated rotation is supported. There is no
overlapping SA window, collision arbitration, gateway-initiated renewal,
IKE rotation, automatic resumption, long soak, RRAS or vendor proof.
See the exact **L2TP transport lab** workflow for a given commit; a green
preflight alone does not establish guest success.
