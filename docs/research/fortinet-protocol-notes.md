# Fortinet protocol notes

What `vpn-ipsec` and `vpn-fortissl` rely on when they talk to a FortiGate. Decisions are in [ADR 0008](../adr/0008-fortinet.md); the research behind these notes is in [Fortinet protocols](../../plans/reports/researcher-261208-0924-fortinet-protocols.md) and [FortiGate lab](../../plans/reports/researcher-261208-0924-fortigate-lab.md).

Every claim carries one tag:

- **[doc]**: Fortinet documentation or release notes (links at the end);
- **[RFC]**: the named RFC;
- **[oc]**: behaviour observed by openconnect (LGPL-2.1), from its source and protocol page;
- **[ofv]**: behaviour observed by openfortivpn (GPL-3.0), from its README, man page and endpoint strings;
- **[UNVERIFIED]**: not confirmed by any source above;
- **[live]**: observed against the lab FortiGate. No claim carries this tag yet; the live interop run re-tags what it observes.

No code or text is copied from openconnect or openfortivpn. Only their behaviour is described.

## FortiOS versions

| FortiOS | IPsec dial-up IKEv2 | SSL VPN tunnel mode | Notes |
| --- | --- | --- | --- |
| 7.2.x | yes | yes | End of support 2026-09-30 [doc] |
| 7.4.x | yes | yes | End of support 2028-11-11 (CSB-260330-1) [doc] |
| 7.6.0–7.6.2 | yes | only on models with more than 2 GB of RAM [doc] | |
| 7.6.3 and later | yes | removed on every model; the configuration is dropped on upgrade [doc] | |
| 7.6.5 and later | phase 1 DH defaults become 20 21 [doc] | — | Older tunnels keep 14 and 5 |
| 8.0.x | yes | none [UNVERIFIED for 8.0 specifically, follows 7.6.3] | |

FortiGate-VM permanent trial [doc]: 1 vCPU, 2 GB RAM, 3 interfaces, 3 policies, 3 routes. Before 8.0.1 it is "low encryption only" (DES or NULL for IPsec, DES-only TLS). The 8.0.1 and 8.0.2 guides drop that line, so AES is expected to work there [UNVERIFIED empirically]. A trial license is bound to one VM instance.

## IKEv2 deltas against the ADR 0007 envelope

| Item | FortiGate behaviour | Tag | What the client does |
| --- | --- | --- | --- |
| Gateway auth | `authmethod` defaults to `psk`; the FortiClient wizard uses PSK with `eap enable` | [doc] | Refuse PSK (RFC 7296 §2.16 [RFC]); the admin sets `authmethod signature` |
| Signature format | `digital-signature-auth` (RFC 7427) defaults to disable | [doc] | Accept legacy methods |
| RSA certificate AUTH | method 1, PKCS#1 v1.5 with SHA-1, when RFC 7427 is off | [doc], [RFC 7296 §3.8] | Accept with `fortigate_compat` |
| ECDSA certificate AUTH | method 9, 10 or 11 by curve when RFC 7427 is off | [UNVERIFIED] | Accept 9 and 10; refuse 11 |
| RSA-PSS | trailer-field quirk reported | strongSwan interop page [doc] | Not supported |
| CERT payloads | an extra self-signed root may follow the leaf; three CERT payloads with an intermediate | strongSwan interop page [doc], [UNVERIFIED count] | Ignore roots that are not the configured CA; one leaf must match `gateway_id` |
| IDr type | FQDN, or the certificate DN | [UNVERIFIED] | Match FQDN or IP today; add DN matching if the capture shows `ID_DER_ASN1_DN` |
| Phase 1 proposals | wizard: `aes128-sha256 aes256-sha256 aes128gcm-prfsha256 aes256gcm-prfsha384 chacha20poly1305-prfsha256`; hand-written configs often `aes256-sha256` only | [doc] | GCM by default; AES-CBC/HMAC with `fortigate_compat` |
| Phase 1 DH | CLI default 14 (5) before 7.6.5; 20 21 from 7.6.5 and in the wizard | [doc] | ECP-384 overlaps; MODP-2048 is refused with the admin workaround |
| Phase 2 | wizard: `aes128-sha1 aes256-sha1 aes128-sha256 aes256-sha256 aes128gcm aes256gcm chacha20poly1305`, PFS 20 21 | [doc] | GCM; CBC/HMAC with `fortigate_compat`; PFS matters only at rekey, which is out of scope |
| EAP | FortiClient supports MSCHAPv2 and TTLS; the EAP proxy accepts other methods | [doc] | MSCHAPv2 |
| `eap-identity` | `use-id-payload` by default; wizard `send-request` | [doc] | Both work: IDi equals the EAP identity |
| `eap-cert-auth`, `ems-sn-check` | off by default | [doc] | Unsupported when on |
| Fragmentation | `fragmentation enable`, MTU 1200, fragments on retransmission; RFC 7383 supported | [doc] | Reassembly only if the measured RSA-chain reply exceeds 1280 bytes |
| NAT-T | `nattraversal enable`; `forced` exists; keepalive 10 s | [doc] | The lab sets `forced`; the NAT-D forcing trick is unproven against FortiGate |
| `negotiate-timeout` | 30 s (1–300) for the whole IKE_AUTH | [doc] | Bounds OTP entry and push approval on the gateway side |
| Lifetimes | phase 1 86400 s; phase 2 43200 s | [doc]; phase 2 [UNVERIFIED] | Sessions last until the gateway rekeys |
| CP attributes | `(1)` address, `(2)` netmask, `(13)` subnet (`0.0.0.0/0` for a full tunnel), `(3)` DNS | debug output in [doc] | Routes from `INTERNAL_IP4_SUBNET` ∩ TSr; keep DNS servers |
| Split DNS, DNS suffix | 7.2.8+ / 7.6.4+ | [doc]; wire encoding [UNVERIFIED] | Not parsed |
| `network-id` | proprietary IKE_SA_INIT attribute to pick a PSK dial-up phase 1 | [doc] | Not sent |
| IKE over TCP | RFC 8229, port 443 | [doc] | Out of scope |

## IPsec MFA

- IKEv2 SAML and the in-band OTP prompt use proprietary EAP extensions that work only with FortiClient [doc: KB 219452, KB 411481].
- Two routes work for other clients [doc: KB 112975, 8.0 EAP guide]:
  - the user appends the OTP to the password (`IpsecConfig.otp = Append`);
  - the RADIUS or FortiAuthenticator backend sends its own push while the EAP exchange waits (`IpsecConfig.push_wait`). This is anecdotal: one strongSwan user reports it [UNVERIFIED].
- Whether FortiGate's EAP proxy relays an MSCHAPv2 secret with an appended TOTP to RADIUS is [UNVERIFIED]. MSCHAPv2 hashes on the client, so the RADIUS server must try each candidate OTP window itself.

## SSL VPN wire protocol

Fortinet does not publish this protocol. Everything below is behaviour observed by [oc] and [ofv]; FortiOS versions may differ.

### Login

1. `GET /` redirects to `/remote/login`; from FortiOS 7.4 the redirect may be JavaScript only [oc]. `GET /<realm>` redirects to `/remote/login?realm=<realm>` [oc].
2. Both clients send `User-Agent: Mozilla/5.0 SV1` [oc], [ofv]. Whether a gateway rejects other agents is [UNVERIFIED]; `vpn-fortissl` sends the same value.
3. `POST /remote/logincheck`, `application/x-www-form-urlencoded`: `ajax=1`, `username`, `realm`, `credential` (the password), `just_logged_in=1` [oc].
   - Success: `Set-Cookie: SVPNCOOKIE=…` [oc], [ofv].
   - HTTP 405: invalid credentials [oc].
   - HTTP 200 with no cookie and a body `ret=…,tokeninfo=…`: a token challenge. The body is comma-separated `name=value` pairs; `chal_msg=` carries the prompt text [oc].
   - HTTP 401 with an HTML form: the form-style 2FA, with hidden `magic`, `reqid` and `grpid` fields and a `credential` field [oc].
4. Token challenge answer: re-`POST /remote/logincheck` with `username`, `code` (the OTP), `realm`, then echoes of `reqid`, `polid`, `grp`, `portal`, `peer`, and `magic` last [oc].
   - FortiToken Mobile push: when `tokeninfo=ftm_push` and the code is blank, send `ftmpush=1` and omit `magic` [oc]. The gateway holds the request until the push is approved or expires [UNVERIFIED: the hold time].
5. Form-style 2FA answer: post the form's hidden fields back with `credential` set to the OTP [oc].

### SAML (external browser)

1. The browser opens `https://<gw>/remote/saml/start?redirect=1`, plus `&realm=<realm>` with a realm [ofv].
2. After the IdP login, the gateway redirects the browser to `http://127.0.0.1:<saml-redirect-port>/?id=<session-id>`. The gateway sets the port with `config vpn ssl settings` / `set saml-redirect-port`, conventionally 8020 [doc], [ofv].
3. The client sends `GET /remote/saml/auth_id?id=<session-id>` and receives `SVPNCOOKIE` [ofv].
4. The callback carries no `state` value [ofv]; the session id is one-shot [UNVERIFIED].

### Configuration

`GET /remote/fortisslvpn_xml` with the cookie returns [oc]:

```xml
<sslvpn-tunnel ver="2" dtls="1">
  <dtls-config heartbeat-interval="10" heartbeat-fail-count="10"/>
  <tunnel-method value="ppp"/>
  <fos platform="FGVM64" major="7" minor="4" patch="3"/>
  <auth-ses tun-connect-without-reauth="0"/>
  <ipv4>
    <dns ip="10.0.0.53"/>
    <dns domain="example.internal"/>
    <split-dns domains="corp.example" dnsserver1="10.0.0.53"/>
    <assigned-addr ipv4="10.212.134.200"/>
    <split-tunnel-info>
      <addr ip="10.0.0.0" mask="255.255.0.0"/>
      <addr ip="192.168.0.0" mask="255.255.255.0" negate="1"/>
    </split-tunnel-info>
  </ipv4>
  <idle-timeout val="3600"/>
  <auth-timeout val="18000"/>
</sslvpn-tunnel>
```

The element names (`assigned-addr`, `dns`, `split-dns`, `split-tunnel-info/addr`, `idle-timeout`, `auth-timeout`, `dtls-config`, `auth-ses`, `fos`, `tunnel-method`) are [oc]. The `<ipv4>` nesting and the attribute spellings are [UNVERIFIED], and the values are illustrative, so the parser looks elements up by name anywhere under the root. `?dual_stack=1` adds IPv6, which is out of scope. A configuration with no `split-tunnel-info` is a full tunnel [oc]. `negate="1"` marks an exclude [oc].

### Tunnel

1. On a new TLS connection, the client sends `GET /remote/sslvpn-tunnel HTTP/1.1` with `Host` and the cookie [oc]. openfortivpn sends `Host: sslvpn` [ofv]; openconnect found that unnecessary [oc].
2. On success, no HTTP response arrives and PPP frames follow at once. On failure, an HTTP response arrives [oc].
3. Each PPP packet is framed with 6 bytes [oc]:

   | Bytes | Field |
   | --- | --- |
   | 0–1 | total length including this header, big-endian |
   | 2–3 | `0x50 0x50` |
   | 4–5 | PPP packet length, big-endian (total − 6) |

   The PPP packet may start with `FF 03` (address and control), then the 16-bit protocol. There is no HDLC byte stuffing and no FCS. A TLS record can carry several frames, and a frame can span records.
4. LCP [oc], [RFC 1661]:
   - the client requests MRU and a Magic-Number, and never ACCM, ACFC or PFC, which the gateway rejects;
   - the exact options FortiGate sends are [UNVERIFIED]; `vpn-fortissl` rejects any it does not know;
   - there is no PPP authentication; that FortiGate never sends an Authentication-Protocol option is [UNVERIFIED];
   - the default MRU is [UNVERIFIED]; `vpn-fortissl` requests 1354 until a capture fixes it.
5. IPCP [oc], [RFC 1332], [RFC 1877]: the client requests address `0.0.0.0`, primary DNS (129) and secondary DNS (131), and accepts the gateway's Nak values. The address also appears in the XML.
6. Keepalive and liveness: openconnect sends LCP Discard-Request as a keepalive and LCP Echo-Request for dead-peer detection [oc]. These are client choices, not a gateway requirement. The XML `idle-timeout` and `auth-timeout` bound the session.
7. DTLS (`GFtype\0clthello\0SVPNCOOKIE\0…`) and the non-PPP `tun` mode exist [oc] and are out of scope.

### Logout

The client closes the tunnel connection, then sends `GET /remote/logout` with the cookie on a new TLS connection [oc]. A cookie cannot reconnect before FortiOS 6.2.1, and reconnecting is unreliable even with `tun-connect-without-reauth` [oc].

### Unknowns that block nothing

- A TLS client certificate is optional on the client side [oc]; the FortiOS setting is [UNVERIFIED].
- A portal with host-check posture would refuse non-FortiClient clients [UNVERIFIED].

## Open questions

The lab run answers the first four; the rest need a gateway this project does not have.

1. The ECDSA AUTH method and IDr type FortiGate sends with `digital-signature-auth disable`.
2. The CERT payload order and the RSA-chain IKE_AUTH reply size.
3. Whether the EAP proxy relays an appended TOTP, and how the gateway handles a retransmitted MSCHAPv2 response during a push.
4. Whether the deliberately wrong NAT-D makes FortiGate encapsulate without `nattraversal forced`.
5. The LCP options and default MRU of a real SSL VPN gateway.
6. Whether gateways gate SSL VPN on the User-Agent.

## Sources

- Fortinet: [CLI 7.4.2 phase1-interface](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/333620), [7.6.6 dial-up over TCP](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/567401), [7.6.7 IKEv2 SAML](https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/951346), [8.0 EAP user authentication](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/913974), [8.0 authentication method](https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/560886/authentication-method), [7.6.0 supported RFCs](https://docs.fortinet.com/document/fortigate/7.6.0/supported-rfcs/372940), [7.6.0 special notices](https://docs.fortinet.com/document/fortigate/7.6.0/fortios-release-notes/877104/special-notices), [7.6.3 special notices](https://docs.fortinet.com/document/fortigate/7.6.3/fortios-release-notes/877104/special-notices), [external-browser SAML](https://docs.fortinet.com/document/fortigate/7.0.5/administration-guide/364443), [KB 219452 MFA for IKEv2 dial-up](https://community.fortinet.com/fortigate-3/technical-tip-required-firmware-software-versions-for-using-fortitoken-mobile-or-otp-mfa-with-fortigate-ikev2-dialup-ipsec-219452), [KB 112975 RADIUS and FortiToken](https://community.fortinet.com/fortigate-3/technical-tip-ikev2-dial-up-ipsec-tunnel-with-radius-and-fortitoken-mfa-112975), [KB 220185 7.6.5 DH defaults](https://community.fortinet.com/fortigate-3/technical-tip-ipsec-tunnels-not-connecting-after-upgrade-to-v7-6-5-or-above-220185), [KB 224876 end of support](https://community.fortinet.com/fortigate-3/technical-tip-fortios-end-of-support-change-for-fortios-v7-4-and-v7-6-224876), [strongSwan Fortinet interop](https://docs.strongswan.org/docs/latest/interop/fortinet.html).
- Clients, behaviour only: [openconnect Fortinet page](https://www.infradead.org/openconnect/fortinet.html), [openconnect `fortinet.c`](https://gitlab.com/openconnect/openconnect/-/blob/master/fortinet.c), [openfortivpn](https://github.com/adrienverge/openfortivpn).
- RFCs: [7296](https://www.rfc-editor.org/rfc/rfc7296), [7427](https://www.rfc-editor.org/rfc/rfc7427), [4754](https://www.rfc-editor.org/rfc/rfc4754), [7383](https://www.rfc-editor.org/rfc/rfc7383), [3602](https://www.rfc-editor.org/rfc/rfc3602), [4868](https://www.rfc-editor.org/rfc/rfc4868), [1661](https://www.rfc-editor.org/rfc/rfc1661), [1332](https://www.rfc-editor.org/rfc/rfc1332), [1877](https://www.rfc-editor.org/rfc/rfc1877).
