# Isolated L2TP/IPsec transport lab

This is a private, fixed-endpoint test of the first transport child, **not**
a public VPN engine. It does not register a profile or change the default
IPsec tunnel. Three distinct levels of evidence are kept separate:

1. **Loopback:** a synthetic authenticated IKE exchange derives both ESP
   associations. Real connected UDP sockets carry protected L2TP, mutual
   PPP EAP-TLS, IPCP, IPv4 echo and stop. No third-party implementation.
2. **Stock IPsec + scripted LNS:** a Linux guest runs the distribution
   strongSwan and a test peer behind kernel XFRM, without xl2tpd. It confirms
   ICCN and negotiates mutual EAP-TLS 1.3 and IPCP. Two userspace stacks
   must echo random 996-byte UDP and 4096-byte TCP payloads byte-for-byte
   across this same protected call, followed by acknowledged StopCCN
   and IKE DELETE. The client requests exact UDP/45020 to UDP/1701 selectors.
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
client unprivileged and checks IKE and kernel state removal on both passes.
The host starts only a non-root, read-only, network-disabled container with
all capabilities dropped. Lab output is limited to stage markers; no guest
keys or packet captures are downloaded.

## Reproduce

On a clean, non-root Linux x86-64 runner, with the pinned Rust toolchain,
Python 3, iproute2 and a local Docker daemon for the guest:

```sh
cargo fetch --locked
bash scripts/interop/l2tp/run.sh --preflight  # loopback only, no Docker
bash scripts/interop/l2tp/run.sh --guest      # includes both guest passes
```

Fetching crates and building the image require network access; the guest
does not. A successful guest run requires all three exact test cases,
two independent child installations, both cleanup checks, the final guest
marker and unchanged host routes/addresses/resolver/TUN snapshot.

The guest uses kernel XFRM because [strongSwan's userspace IPsec backend](https://github.com/strongswan/strongswan/blob/6.0.1/src/libipsec/ipsec_sa.c#L300-L304)
does not support transport mode. No stock PPP interoperability is asserted:
the test client requires the EAP Success identifier to match the preceding
response ([RFC 3748 §4.2](https://www.rfc-editor.org/rfc/rfc3748#section-4.2));
[pppd's authenticator](https://github.com/ppp-project/ppp/blob/v2.5.2/pppd/eap.c#L293-L316)
increments it. There is no fallback to a weaker PPP method.

Explicit limits: IPv4 with two exact endpoints, single short exchange
(30 seconds, 1024 packets), no live rekey or DPD scheduling, no IP address
translation, no host route/DNS installation, no IKEv1, no vendor VM.
A private connected socket is not a reusable public VPN session.
