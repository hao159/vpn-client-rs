# Research: Fortinet protocol surface for M4

Date: 2026-12-08. Scope: (1) FortiGate deltas on top of our IKEv2/IPsec engine ([ADR 0007](../../docs/adr/0007-ipsec-rust-native.md)), (2) FortiGate SSL VPN tunnel mode, (3) SAML and MFA. This is planning input only. No code was written.

## Bottom line

1. **Build for IKEv2 first.** Fortinet removed SSL VPN tunnel mode from every model in FortiOS 7.6.3 and points users to IPsec dial-up. Today, SSL VPN tunnel mode exists only on FortiOS 7.4.x, which reaches End of Support on 2028-11-11, and on 7.6.0 to 7.6.2 for models with more than 2 GB of RAM.
2. **A stock FortiClient dial-up tunnel does not fit our IKEv2 envelope today.** The FortiGate wizard authenticates the gateway with a **pre-shared key** plus EAP-MSCHAPv2. ADR 0007 accepts only ECDSA certificates, and RFC 7296 §2.16 says EAP "MUST be used in conjunction with a public-key-signature-based authentication of the responder". Supporting a PSK gateway is therefore a security decision for the user, not just an engineering task (see Implications).
3. **IKEv2 SAML and the in-band IKEv2 OTP prompt use proprietary Fortinet extensions.** Fortinet states both work only with FortiClient. Treat them as blocked. Third-party clients can still use MFA when the RADIUS backend sends an out-of-band push, or when the user appends the OTP to the password.
4. **SSL VPN tunnel mode, including its SAML and token flows, is well understood from openconnect (LGPL) and openfortivpn (GPL) behaviour.** It is small: HTTPS login, XML config, then raw PPP with a 6-byte header over TLS. `ppproto` cannot be reused, so LCP and IPCP must be written by hand. It is a shrinking target.

Source credibility, highest first: Fortinet docs.fortinet.com (primary), Fortinet release notes, IETF RFCs, then the openconnect source (LGPL-2.1; read for behaviour, no code taken) and the openfortivpn README, man page and endpoint strings (GPL-3.0; read for behaviour only). Fortinet community technical tips are written by Fortinet staff but carry less authority than the docs. User forum posts are anecdotal and are labelled as such.

---

## Q1. FortiGate IKEv2 dial-up compared with our envelope

| Item | FortiGate behaviour | Source | Delta for us |
| --- | --- | --- | --- |
| Gateway authentication in the FortiClient remote-access wizard | `authmethod` defaults to `psk`. The 7.6 wizard and SAML examples use "Pre-shared key" with `eap enable` and `eap-identity send-request` | [CLI 7.4.2 phase1-interface][cli742]; [7.6.6 custom TCP port example][tcp766]; [7.6.7 SAML guide][saml767] | **Major.** We need to verify a shared-key MIC AUTH (RFC 7296 §2.15) |
| Phase 1 proposals | The wizard writes `aes128-sha256 aes256-sha256 aes128gcm-prfsha256 aes256gcm-prfsha384 chacha20poly1305-prfsha256`. The 7.4.2 CLI reference does not list a default. AES-GCM is configurable (`aes128gcm-prf*`, `aes256gcm-prf*`). Field configs often use `aes256-sha256` only | [tcp766]; [cli742]; [KB 208769 strongSwan+NPS][kbss]; [KB 411481][kbcert] | GCM overlaps when the admin used the wizard. AES-CBC with HMAC-SHA256 is needed for typical hand-written configs |
| Phase 1 DH groups | CLI default is `14` in the 7.4.2 table, and legacy tunnels use "14 and 5". From **7.6.5**, CLI defaults are groups **20 21** and upgraded tunnels get 14 20 21. The wizard writes `20 21` | [cli742]; [KB 220185 (7.6.5 change, id 1107163)][kb765]; [tcp766] | ECP-384 (group 20) overlaps on 7.6.5+ and wizard configs. Older CLI-made tunnels need **MODP-2048**. ECP-256 and X25519 are not in Fortinet's defaults |
| Phase 2 | The wizard writes `aes128-sha1 aes256-sha1 aes128-sha256 aes256-sha256 aes128gcm aes256gcm chacha20poly1305`, with PFS groups 20 21 | [tcp766] | GCM overlaps. **PFS** on the CHILD SA is only exercised at rekey, which we do not do |
| Signature authentication | `digital-signature-auth` (RFC 7427) defaults to **disable**. `rsa-signature-format` defaults to pkcs1. `signature-hash-alg` defaults to sha2-512 (it applies with RFC 7427). With no imported certificate, FortiGate uses `Fortinet_Factory`, signed by Fortinet's own CA | [cli742]; [Fortinet auth-method guide][fauth]; [strongSwan Fortinet interop][ssforti] | With signatures but without RFC 7427, the gateway sends the legacy AUTH method (RSA = 1) [UNVERIFIED: whether ECDSA keys use method 9/10/11]. Our verifier accepts only method 14. strongSwan reports a Fortinet RSA-PSS trailer-field quirk and an extra self-signed root CERT payload in IKE_AUTH |
| EAP methods | "FortiClient IKEv2 only supports initiating EAP-MSCHAPv2 and EAP-TTLS". The client default is MSCHAPv2. EAP-TTLS/PAP needs FortiClient 7.4.3+. The FortiOS eap_proxy also accepts other methods, and "third-party VPN clients supporting other EAP methods may authenticate" | [8.0 EAP user authentication][eap80]; [KB 418199][kbeap] | EAP-MSCHAPv2 matches. TTLS is needed only for LDAP-backed users |
| `eap-identity` | Defaults to `use-id-payload`. The wizard sets `send-request` | [cli742] | Both work, because our IDi equals our EAP identity |
| `eap-cert-auth` / `ems-sn-check` | Both default to disable. When enabled, they need a client certificate or a FortiClient EMS serial number | [cli742]; [7.2.8 IKE enhancements][e728] | Out of envelope. Profiles with these enabled cannot connect |
| IKE fragmentation | `fragmentation enable` ("fragment IKE message on re-transmission"), MTU 1200. Upgraded tunnels may get `disable`. RFC 7383 is listed as supported | [cli742]; [7.6.0 supported RFCs][rfcs760] | Not needed for PSK+EAP, because messages are small. Needed with certificate chains (FortiGate sends 3 CERT payloads) |
| NAT-T | `nattraversal enable` by default. A `forced` option exists. `keepalive` is 10 s | [cli742] | Our forced NAT-D trick is unproven against FortiGate. An admin can set `forced`. FortiGate's 10 s keepalive is shorter than our 20 s, which is harmless |
| IKE over TCP | RFC 8229, IKEv2 only, `transport udp | udp-fallback-tcp | tcp` (`auto` in 7.6+/8.0). `ike-tcp-port` defaults to 443. In 8.0, `ike-tcp-service` defaults to disable, and `ike-tls-service` adds TLS 1.3 wrapping. Dial-up over TCP needs FortiClient 7.4.1. The proprietary `fortinet-esp` must stay disabled for dial-up | [tcp766]; [8.0 IPsec over TCP][tcp80] | Optional new transport: RFC 8229 framing over a TCP socket. UDP is the default |
| UDP 443 | "Configurable UDP port for IKE" exists in the 8.0 guide. The search said 7.6.5+ [UNVERIFIED version] | [tcp80] (page navigation) | Already covered, because we use one configurable UDP port |
| DPD | `dpd on-demand`, `dpd-retrycount 3`, `dpd-retryinterval` default not specified | [cli742] | We already answer INFORMATIONAL requests |
| Lifetimes | Phase 1 `keylife` 86400 s, confirmed by "lifetime/rekey: 86400/85537". Phase 2 `keylifeseconds` default 43200 s [UNVERIFIED] | [cli742]; [tcp766] | Sessions should survive about 12 h, against about 1 h on strongSwan, so rekey is less urgent for FortiGate. Who starts the CHILD rekey on dial-up is [UNVERIFIED] |
| `negotiate-timeout` | 30 s (range 1 to 300) | [cli742]; [eap80] | Affects MFA: the whole IKE_AUTH, including OTP or push, must finish within 30 s unless the admin raises it |
| Mode-cfg (CP) attributes | Observed: `(1)` address, `(2)` netmask, `(13)` subnet (`0.0.0.0/0` for full tunnel), `(3)` DNS. Split tunnel uses `ipv4-split-include`. Split DNS uses `dns-mode` / `internal-domain-list` (7.2.8+). The IKEv2 DNS suffix `dns-suffix-search` needs FortiOS 7.6.4+ and FortiClient 7.4.4+ | [saml767] debug; [e728]; [7.6.4 IPsec DNS suffix][dnssfx] | Read `INTERNAL_IP4_SUBNET` (13) as routes, not only the narrowed TS. strongSwan notes "a single set of subnets per CHILD_SA". Wire encoding of split DNS and DNS suffix is [UNVERIFIED]: RFC 8598 or private |
| FortiClient-specific items | `network-id` is a proprietary IKE_SA_INIT attribute (0 to 255) used to choose among several PSK dial-up phase 1s on one IP. The debug shows "FortiClient UID". Vendor ID payloads are [UNVERIFIED] | [KB 411481][kbcert]; [KB 152361 multi-dialup][kbnetid]; [tcp766] | Needed only for multi-gateway PSK hubs. A user report shows stock strongSwan 5.9.5 connecting to FortiOS 7.6.7 with PSK+EAP-MSCHAPv2 and ecp384, so no Fortinet vendor ID appears to be required [anecdotal: [forum 223635][kbpsk]] |

## Q2. SAML and MFA over IKEv2

- **SAML (FortiOS 7.2.8+, FortiClient 7.2.4+).** The authd daemon listens on TCP `auth-ike-saml-port` (default 1001). From 7.6.1 it can also listen on `ike-tcp-port`. The interface is bound with `ike-saml-server`. FortiClient opens HTTPS to that port, follows the redirect to the IdP, and posts the SAML response back. FortiGate then returns "a temporary token ID". FortiClient starts IKEv2, authenticates the gateway with PSK or a signature, and "proves ownership of the cached user authentication" over EAP-MSCHAPv2 or EAP-TTLS. The debug shows the auth cache keyed by the FortiClient UID. An external browser is supported from 7.6.1. Sources: [saml767], [eap80], [e728].
- **This is not open.** Fortinet describes "a proprietary protocol for IKEv2 SAML authentication" ([KB 411481][kbcert]). The HTTP paths, the token format and how the UID reaches the gateway are [UNVERIFIED]. No open-source client implementing it was found (searches 2026-12-08).
- **OTP and FortiToken over IKEv2 EAP.** "FortiGate triggering MFA prompts for IKEv2 Dialup Gateway clients relies on proprietary EAP extensions. It is only supported when FortiClient is used … Manual OTP code entry or FortiToken mobile push for other VPN clients is not supported" ([KB 219452][kbreq]). Two workarounds are documented for non-FortiClient clients:
  - append the OTP to the password ([KB 112975][kbftk], for iOS native; [eap80], for EAP-TTLS);
  - let a RADIUS or FortiAuthenticator backend send its own push while the EAP exchange waits. This is anecdotal: a strongSwan user reports it working with Entra push ([kbpsk]).

  Both need IKE_AUTH to tolerate a 30 to 60 s gateway delay.

## Q3. SSL VPN tunnel-mode wire protocol

Sources: the openconnect `fortinet.c` and `ppp.c` source and protocol page ([oc-doc], [oc-src]), and openfortivpn's README, man page and endpoint strings ([ofv]). These were read for behaviour only, and no code was copied. Fortinet does not publish this protocol, so everything below is **behaviour observed by these clients**, not a specification.

1. **Realm and landing.**
   - `GET /` redirects to `/remote/login`. From FortiOS 7.4 the redirect may be JavaScript only.
   - `GET /<realm>` redirects to `/remote/login?realm=<realm>`.
   - openconnect and openfortivpn send `User-Agent: Mozilla/5.0 SV1`. Whether a gateway rejects other user agents is [UNVERIFIED].
2. **Login.** The client sends `POST /remote/logincheck` as form-urlencoded `username`, `credential` (the password), `realm`, `ajax=1` and `just_logged_in=1`.
   - Success sets the cookie **`SVPNCOOKIE`**.
   - HTTP 405 means the credentials are invalid.
   - A 200 response without a cookie and with a body `ret=…,tokeninfo=…` is a **token challenge**. The body can carry a prompt after `chal_msg=`, which openconnect shows to the user.
3. **Token challenge (2FA).** The client re-posts `username`, `code` (the OTP), `realm`, and echoes `reqid`, `polid`, `grp`, `portal`, `peer` and `magic`, with `magic` last.
   - When `tokeninfo=ftm_push` and the code is blank, the client drops `magic` and sends `ftmpush=1` to trigger FortiToken Mobile push.
   - A 401 with an HTML form is a second, HTML-form 2FA style. It has hidden `magic`, `reqid` and `grpid` fields and a `credential` field.
4. **SAML (FortiOS 7.0.1+ for the external browser).**
   - The user's browser opens `https://<gw>/remote/saml/start?redirect=1`, plus the realm if one is used.
   - After the IdP login, the gateway redirects the browser to `http://127.0.0.1:<saml-redirect-port>/?id=<session-id>`. The port is set on the gateway with `config vpn ssl settings / set saml-redirect-port`. The conventional value is 8020; 0 means FortiClient uses its embedded browser.
   - The client then sends `GET /remote/saml/auth_id?id=<session-id>` and receives `SVPNCOOKIE`.
   - Fortinet notes that realms combined with the external browser fail for FortiClient. Sources: [ofv], [Fortinet external-browser SAML][samlext].
   - A non-browser client must therefore (a) hand a URL to a browser and (b) run a one-shot localhost HTTP listener, or accept a pasted session id or cookie.
5. **Config.** `GET /remote/fortisslvpn_xml` (add `?dual_stack=1` for IPv6) returns `<sslvpn-tunnel ver="2" dtls="1">`. The fields are:
   - `assigned-addr`, `dns ip/domain`, `split-dns domains/dnsserverN`, and `split-tunnel-info/addr`, which can be `negate="1"` for excludes;
   - `idle-timeout`, `auth-timeout`, `dtls-config heartbeat-*`, `auth-ses tun-connect-without-reauth`, `fos platform/version` and `tunnel-method ppp|tun`.

   The legacy `GET /remote/fortisslvpn` (FortiOS 4-era HTML) is used only as a liveness check. Before FortiOS 6.2.1, a cookie cannot be reused to reconnect, and openconnect reports that reconnecting "still doesn't work very well" even with `tun-connect-without-reauth`.
6. **Tunnel.** The client sends `GET /remote/sslvpn-tunnel HTTP/1.1` with the cookie on a TLS connection. **On success no HTTP response arrives**, and PPP frames follow immediately. On failure an HTTP response arrives. openfortivpn reopens the TLS connection and sends `Host: sslvpn`; openconnect found neither necessary.
7. **Framing.** Each PPP packet carries a 6-byte header:
   - bytes 0 to 1: total length, including the header (big-endian);
   - bytes 2 to 3: the magic value `0x5050`;
   - bytes 4 to 5: the PPP payload length.

   The PPP packet that follows may start with `FF 03` (address and control). A record may hold several frames back to back. There is no HDLC byte stuffing and no FCS.
8. **LCP and IPCP.**
   - The server rejects Async-Control-Character-Map (ACCM) and address- and protocol-field compression (ACFC and PFC). openconnect requests MRU and a Magic-Number, without ACCM or compression.
   - IPCP negotiates the IP address and DNS (options 129 and 131). The address also appears in the XML.
   - IPv6CP is used with dual stack.
   - There is no PPP authentication, because authentication is the HTTPS cookie [UNVERIFIED that FortiGate never sends an LCP Auth option].
   - The exact LCP options FortiGate sends are [UNVERIFIED].
9. **Keepalive and liveness.** openconnect sends a PPP Discard-Request as keepalive and an LCP Echo-Request for dead-peer detection. These are openconnect's choices, not a FortiGate requirement. The XML `idle-timeout` (for example 3600 s) and `auth-timeout` (for example 18000 s) bound the session.
10. **DTLS.**
    - The client does a DTLS handshake to the same port and sends `GFtype\0clthello\0SVPNCOOKIE\0<cookie>\0`.
    - The server answers `GFtype\0svrhello\0handshake\0ok|fail\0`.
    - PPP then runs over DTLS, and openconnect prefers it.
    - The DTLS version is [UNVERIFIED].
    - A non-PPP "v2"/`tun` wire protocol exists from about v5.6.6 and is unimplemented anywhere open.
11. **Logout.** The client closes the tunnel connection, then sends `GET /remote/logout` on a new HTTPS connection.
12. **Client certificate.** A TLS client certificate is optional and supported by openconnect ([oc-doc]). The FortiOS knob is [UNVERIFIED].
13. **Host check.** A portal host-check (AV/FW posture) would block a non-FortiClient client [UNVERIFIED; no primary source found].

## Q4. Status of SSL VPN tunnel mode

| FortiOS | SSL VPN tunnel mode | Source |
| --- | --- | --- |
| 7.4.x | Present on all models. End of Engineering Support 2027-05-11, End of Support **2028-11-11**, extended by CSB-260330-1 | [KB 224876][kbeos]; [endoflife.date][eol] |
| 7.6.0 to 7.6.2 | Removed from 2 GB RAM models (FGT-40F, 60F, 61F and their wireless variants, and FGR-60F 2 GB and 4 GB) for tunnel *and* web mode. Other models keep it | [7.6.0 special notices][rn760] |
| 7.6.3+ | "SSL VPN tunnel mode is not longer [sic] supported on any models." The configuration is not kept on upgrade. Web mode becomes "Agentless VPN" and is also removed on 40F, 60F, 61F, FGR-60F 2 GB, 90G and 91G | [7.6.3 special notices][rn763] |
| 8.0 | Line released 2026-04-21. No tunnel mode, following 7.6.3 [UNVERIFIED for 8.0 specifically] | [eol] |
| 7.2 | End of Support 2026-09-30, already past | [eol] |

Auto-upgrade is enabled by default from 7.4.5 and 7.6.1 (community report, [UNVERIFIED]). This speeds up the loss of tunnel mode in the field.

## Q5. Crates (checked 2026-12-08 against the `deny.toml` allow list)

| Need | Candidate | License | Verdict |
| --- | --- | --- | --- |
| PPP LCP/IPCP | `ppproto` 0.2.1 (embassy-rs, last commit 2024-11-14) | MIT OR Apache-2.0 ✓ | **Not usable.** Only the HDLC serial `PPPoS` type is public, and the `ppp` state machines are private. LCP handles only ACCM and Auth (PAP), sends ACCM itself (which FortiGate rejects), and rejects MRU and Magic. IPCP covers the address and DNS1/2 (129/131) well. Use it as a design reference. Writing about 400 to 600 lines of LCP/IPCP by hand is lower risk than forking |
| PPP (other) | `ppp` 2.3, `embassy-net-ppp` 0.3 | MIT/Apache | `ppp` is unrelated to the network protocol. `embassy-net-ppp` wraps `ppproto` for embassy |
| TLS | `rustls` 0.23.48 (already in `Cargo.lock`) with `tokio-rustls` 0.26.6 | MIT OR Apache-2.0 / ISC ✓ | **Use.** The tunnel step needs the raw TLS stream after a GET that behaves like CONNECT, so a high-level HTTP client cannot own the connection |
| HTTP/1.1 | `httparse` 1.10.1 with hand-written requests; `reqwest` 0.13.5 (rustls) as the alternative | MIT OR Apache-2.0 ✓ | **httparse.** About 5 endpoints, quirky status codes (401/405), cookies only `SVPNCOOKIE`, and JavaScript redirects. reqwest adds a large tree and still cannot do the tunnel step |
| XML | `roxmltree` 0.21.2 / `quick-xml` 0.42 | MIT OR Apache-2.0 / MIT ✓ | **roxmltree** (read-only DOM, small) |
| DTLS | `dtls` 0.17.3 / `webrtc-dtls` 0.12 (webrtc-rs) | MIT/Apache ✓ | **Defer.** rustls has no DTLS. These are large WebRTC-oriented crates. TLS-only works, because openconnect falls back to TLS |
| SAML | `samael` 0.0.22 | MIT ✓ | **Not needed.** The client never parses SAML. The gateway is the service provider, and the client only needs a URL and a localhost callback |
| URL | `url` 2.5.9 (already in the lockfile) | MIT OR Apache-2.0 ✓ | Use |
| Fortinet protocol | none on crates.io | none | Confirmed again (see [protocol-landscape](../../docs/research/protocol-landscape.md)) |

openfortivpn is GPL-3.0 (GitHub API, pushed 2026-11-30). openconnect is LGPL-2.1. Both are for reading behaviour only.

## Q6. Interactive authentication needs

`Capabilities::interactive_auth` is a bare `bool` (`crates/vpn-core/src/capabilities.rs:40`), and `EngineContext` has no prompt channel (`crates/vpn-core/src/engine.rs:16`). The Fortinet flows need:

1. **A prompt channel from the engine to the application.** The engine sends a request and awaits the answer, cancellable through the existing token. The request kinds are:
   - `Secret { label }`: password;
   - `Otp { message }`: the `tokeninfo` / `chal_msg` / HTML-form challenge;
   - `PushPending { message }`: informational, the application may cancel;
   - `Browser { url }`: the engine owns the localhost callback listener and gets back the session id.

   Omnitun's `Prompter` trait in `SessionContext` is a reference shape ([omnitun.md](../../docs/research/omnitun.md)).
2. **External session injection.** Accept an `SVPNCOOKIE`, or a SAML session id, obtained outside the library, as openconnect's `--cookie` and openfortivpn's `--cookie-on-stdin` do. This keeps browsers and GUIs out of the library and is the KISS path for SAML.
3. **Timeouts.** `EngineContext.connect_timeout` must not count time spent waiting on the user, or must be raised for interactive profiles. SAML takes minutes, and IKEv2 adds the gateway's 30 s `negotiate-timeout` on top.
4. **Retry semantics.** An OTP is single-use, and a SAML id is one-shot. Session-level retry must re-prompt or stop. It must never replay the answer. An authenticated refusal stays `Rejected`, as in ADR 0007.
5. **Credential hygiene.** The OTP, cookie and session id are secrets. They must have redacted `Debug` and be zeroized like the EAP password.

---

## Options compared

| Option | Reach (2026-12) | Complexity | Security fit | Lifespan | Rank |
| --- | --- | --- | --- | --- | --- |
| A. FortiGate deltas in the IKEv2 engine (PSK gateway auth, MODP-2048, AES-CBC/HMAC-SHA2, legacy RSA AUTH, CP subnet routes) | All FortiOS versions, which is where Fortinet sends everyone | Medium: additions to existing code | PSK gateway auth weakens the ADR 0007 stance (group PSK, MSCHAPv2) and needs a user decision | Long | **1** |
| B. SSL VPN tunnel mode over TLS (no DTLS), password, token and SAML-cookie flows | 7.4.x until 2028-11-11, and 7.6.0 to 7.6.2 on larger models | Medium: new crate; HTTP, PPP and XML written by hand | TLS with webpki and a normal server certificate is a good fit | Shrinking, at most about 2 years | **2** |
| C. IKEv2 SAML and in-band IKEv2 OTP | FortiClient only | High: reverse engineering | Proprietary, and EULA and interop risk | n/a | **Do not pursue**; record it as blocked |
| D. DTLS for SSL VPN | Same as B | High: no rustls DTLS | Adds a large dependency | Shrinking | Defer |

## Implications for the M4 plan

**IKEv2 engine additions for a stock FortiClient-style dial-up tunnel**, in order:

1. **PSK gateway authentication (shared-key MIC AUTH), with EAP-MSCHAPv2 unchanged.** This is the blocker for wizard-made tunnels. It needs an explicit user decision, because ADR 0007 says "Gateway certificate verification is therefore not optional" and RFC 7296 §2.16 requires the responder to use a signature with EAP. Anyone who knows the group PSK can impersonate the gateway and capture MSCHAPv2 for offline cracking. Options:
   - (a) support PSK behind an explicit opt-in profile flag with a documented warning;
   - (b) require `authmethod signature` on the FortiGate;
   - (c) both.
2. **Wider algorithm coverage.** MODP-2048 (group 14), for pre-7.6.5 CLI defaults, and AES-CBC with HMAC-SHA256 for IKE and ESP. These are already listed as follow-ups in ADR 0007. ECP-384 already covers 7.6.5+ defaults and the wizard.
3. **Legacy signature AUTH.** RSA PKCS#1 (method 1), and probably RFC 4754 ECDSA (methods 9 to 11), because `digital-signature-auth` is off by default. Tolerate extra self-signed CERT payloads.
4. **Routes from CP `INTERNAL_IP4_SUBNET` (13)**, in addition to the narrowed traffic selectors.
5. **IKE_AUTH waits** of at least 60 s for MFA through the RADIUS backend, and a documented "append the OTP to the password" mode.
6. **Optional, in order:**
   - RFC 8229 TCP transport (port 443), for networks that block UDP;
   - RFC 7383 fragmentation, needed only with certificate chains;
   - rekey, less urgent because FortiGate uses a 24 h IKE lifetime and probably a 12 h CHILD lifetime;
   - the `network-id` attribute, only for hubs with several PSK dial-up tunnels.
7. **Prove or drop the NAT-D forcing against FortiGate.** `nattraversal forced` is the documented fallback on the gateway side.

**The minimal SSL VPN client (new `vpn-fortissl` crate):**

1. tokio-rustls connection with webpki verification and an optional client certificate.
2. Minimal HTTP/1.1 over `httparse`: `/remote/login` with the realm, `/remote/logincheck` (password, then the `tokeninfo` / `ftm_push` / HTML-form challenge), `/remote/saml/auth_id`, `/remote/fortisslvpn_xml` and `/remote/logout`.
3. An XML config parser using roxmltree, mapped to `TunnelConfig`: address, DNS, split include and exclude, and timeouts.
4. The `GET /remote/sslvpn-tunnel` upgrade, then a 6-byte `0x5050` frame codec.
5. Minimal LCP, IPCP and (later) IPv6CP state machines written by hand: MRU and Magic-Number, no ACCM, ACFC or PFC; Echo and Discard keepalives; Terminate on disconnect.
6. A packet bridge to the ADR 0004 channel, the same as the other engines. No DTLS and no `tun` wire protocol.

**Interactive auth:**
- Turn `interactive_auth` into a real contract: a cancellable prompt channel (Secret, OTP, push pending, browser URL) and external cookie or session-id injection.
- Keep interactive waits out of `connect_timeout`.
- Never replay an OTP or SAML id on retry.
- IKEv2 SAML and in-band IKEv2 OTP stay out of scope, because the protocol is proprietary and FortiClient-only.

**Lab risk:**
- The M4 exit criterion needs a live FortiGate.
- The FortiGate-VM permanent evaluation license is documented (7.2 guide) as "low encryption operation, 1 CPU and 2 GiB of memory", with three interfaces, policies and routes ([eval license][evallic]).
- 2 GiB is likely to put a 7.6 eval VM in the "no SSL VPN" class, and the "low encryption" limit may exclude AES. Both are [UNVERIFIED].
- A paid or partner VM, or a borrowed appliance, may be required. Otherwise the roadmap's "recorded reason the milestone is blocked" applies.

## Limitations of this research

- No FortiGate was tested. Every FortiGate behaviour comes from documentation, debug output in the docs, or open-source client behaviour.
- The default phase 1 and phase 2 proposals in the 7.4 CLI and the phase 2 key lifetime were not confirmed from the CLI tables.
- The SSL VPN wire details come from openconnect and openfortivpn, which reverse-engineered them. FortiOS versions may differ.
- Fortinet docs pages were read through a text stripper. Navigation noise means a few defaults may sit outside the extracted section.

## Unresolved questions

1. Will the user accept PSK gateway authentication with EAP (security trade-off against ADR 0007), or require FortiGate `authmethod signature`?
2. Is a FortiGate available for M4, which version and which license? Does the eval license allow AES and SSL VPN?
3. Which AUTH method does FortiGate send for ECDSA certificates when `digital-signature-auth` is disabled: RFC 4754 methods 9 to 11, or something else?
4. What is the wire encoding of the IKEv2 split DNS and DNS suffix attributes (7.2.8+ and 7.6.4+): RFC 8598 or private?
5. Who starts CHILD SA rekeying on a FortiGate dial-up tunnel, and is the phase 2 default really 43200 s?
6. Does the forced NAT-D trick make FortiGate encapsulate when `nattraversal enable` is set and there is no real NAT?
7. Is SSL VPN tunnel mode worth building for a target that loses support by 2028-11-11, or should M4 be limited to IKEv2 and record SSL VPN as deferred?
8. Do FortiGates gate SSL VPN on the User-Agent, or on host-check posture, for non-FortiClient clients?

[cli742]: https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/333620
[tcp766]: https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/567401
[tcp80]: https://docs2.fortinet.com/document/fortigate/8.0.0/administration-guide/351073
[saml767]: https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/951346
[eap80]: https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/913974
[e728]: https://docs.fortinet.com/document/fortigate/7.2.0/new-features/344561/enhancing-ipsec-security-and-performance-7-2-8
[dnssfx]: https://docs.fortinet.com/document/fortigate/7.6.4/administration-guide/707911
[rfcs760]: https://docs.fortinet.com/document/fortigate/7.6.0/supported-rfcs/372940
[fauth]: https://docs.fortinet.com/document/fortigate/8.0.0/administration-guide/560886/authentication-method
[rn760]: https://docs.fortinet.com/document/fortigate/7.6.0/fortios-release-notes/877104/special-notices
[rn763]: https://docs.fortinet.com/document/fortigate/7.6.3/fortios-release-notes/877104/special-notices
[samlext]: https://docs.fortinet.com/document/fortigate/7.0.5/administration-guide/364443
[evallic]: https://docs.fortinet.com/document/fortigate-private-cloud/7.2.0/kvm-administration-guide/504166/fortigate-vm-evaluation-license
[kb765]: https://community.fortinet.com/fortigate-3/technical-tip-ipsec-tunnels-not-connecting-after-upgrade-to-v7-6-5-or-above-220185
[kbeap]: https://community.fortinet.com/t5/FortiGate/Technical-Tip-FortiOS-IKEv2-EAP-user-authentication-operation/ta-p/418199
[kbcert]: https://community.fortinet.com/t5/FortiGate/Technical-Tip-Certificate-Authentication-for-FortiClient-remote/ta-p/411481
[kbreq]: https://community.fortinet.com/fortigate-3/technical-tip-required-firmware-software-versions-for-using-fortitoken-mobile-or-otp-mfa-with-fortigate-ikev2-dialup-ipsec-219452
[kbftk]: https://community.fortinet.com/fortigate-3/technical-tip-ikev2-dial-up-ipsec-tunnel-with-radius-and-fortitoken-mfa-112975
[kbss]: https://community.fortinet.com/fortigate-3/technical-tip-fortigate-dialup-vpn-ikev2-radius-nps-with-strongswan-on-ubuntu-208769
[kbpsk]: https://community.fortinet.com/support-forum-92/strongswan-connecting-to-fortigate-ikev2-ipsec-vpn-using-psk-eap-223635
[kbnetid]: https://community.fortinet.com/fortigate-3/technical-tip-fortigate-hub-with-multiple-ipsec-dial-up-phase1-using-ikev2-and-psk-authentication-152361
[kbeos]: https://community.fortinet.com/fortigate-3/technical-tip-fortios-end-of-support-change-for-fortios-v7-4-and-v7-6-224876
[eol]: https://endoflife.date/fortios
[ssforti]: https://docs.strongswan.org/docs/latest/interop/fortinet.html
[oc-doc]: https://www.infradead.org/openconnect/fortinet.html
[oc-src]: https://gitlab.com/openconnect/openconnect/-/blob/master/fortinet.c
[ofv]: https://github.com/adrienverge/openfortivpn

RFCs: [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296) §2.15, §2.16, §2.23; [RFC 7427](https://www.rfc-editor.org/rfc/rfc7427); [RFC 4754](https://www.rfc-editor.org/rfc/rfc4754); [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383); [RFC 8229](https://www.rfc-editor.org/rfc/rfc8229); [RFC 8598](https://www.rfc-editor.org/rfc/rfc8598); [RFC 1661](https://www.rfc-editor.org/rfc/rfc1661); [RFC 1332](https://www.rfc-editor.org/rfc/rfc1332); [RFC 1877](https://www.rfc-editor.org/rfc/rfc1877).
