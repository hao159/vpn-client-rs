# IKEv2/ESP in Rust: native initiator path (M3 research)

Date: 2026-12-08. Scope: the Rust-native path for a userspace IKEv2 initiator with UDP-encapsulated ESP and no kernel XFRM. This was read-only research and no code was changed. Crate sources were downloaded and read under the session scratchpad. strongSwan facts come from its `master` and `5.9.14` sources and its docs. No code was compiled or run against a server.

## Bottom line

1. **No crate can be adopted as a dependency.** There is one Rust IKEv2 initiator with ESP on crates.io, `ryke` 0.3.0 (MIT). It has a single author, 4 commits and 0 stars, and nothing has been pushed since 2026-07-16. Its sockets are blocking `std` sockets, its ESP has no replay window, and it depends on `rsa` 0.9, which RUSTSEC-2023-0071 flags. `fynx-proto` is an alpha SSH+IPsec bundle whose strongSwan interop tests are marked ignored. `strongswan`/`strongswan-sys` are GPL-2.0-or-later FFI to charon, which `deny.toml` bans. The remaining crates are parsers or VICI control clients. Omnitun's `vpn-ipsec` (Apache-2.0) is the best reference, and we read it without copying any code.
2. **A native initiator is feasible with no custom crypto.** For the prototype, ring 0.17.14 (already in the tree) covers everything except the legacy primitives that EAP-MSCHAPv2 needs (MD4, DES). Those come from RustCrypto `md4`/`des` (MIT OR Apache-2.0), and `sha1` is optional because ring has a legacy SHA-1. Certificate checks reuse `rustls-webpki` 0.103, which is already in the workspace.
3. **The key interop trick is a forced NAT.** RFC 7296 §2.23 allows a responder to send *raw* ESP (IP protocol 50) unless a NAT is detected, and receiving raw ESP needs a privileged raw socket. The client must therefore start on UDP 4500 and send a deliberately wrong `NAT_DETECTION_SOURCE_IP`, so that the gateway must UDP-encapsulate. strongSwan's own `encap = yes` and Omnitun both do exactly this.
4. **Recommendation, ranked:**
   1. Write our own initiator crate on ring + rustls-webpki. The prototype envelope is a certificate-authenticated gateway (RFC 7427) with EAP-MSCHAPv2 or a PSK for the client, AES-256-GCM, and ECP-256/X25519 (§4).
   2. Depend on `ryke` after upstream fixes. This is not viable today (§1).
   3. Use FFI to strongSwan's charon/libipsec. Its GPL-2.0 license is banned by policy.
5. **Effort:** about 2,500–3,500 lines of non-test code and 2–3 engineer-weeks unassisted for an M2-style prototype. That is roughly twice the OpenVPN prototype, because IKE carries its own key schedule, ESP and EAP. Production adds about 4,000–6,000 lines and 6–10 weeks `[UNVERIFIED forecast]`. Unlike M2, the key derivation *can* be checked against known answers: stock strongSwan logs SKEYSEED, SK_* and the CHILD_SA keys at log level 4 (§5).

## 1. Existing crates and repositories

| Candidate | License | Role / maturity | Fit | Verdict |
|---|---|---|---|---|
| `ryke` 0.3.0 ([excitoon/ryke](https://github.com/excitoon/ryke), created 2026-07-05, last push 2026-07-16, 4 commits, 0 stars, 2 open PRs/issues) | MIT | Initiator and responder for IKEv2 and IKEv1. It has about 7.7k lines of code: PSK, RFC 7427 cert auth, EAP-MSCHAPv2, NAT-T on 4500, RFC 7383 fragments, CHILD/IKE rekey, MOBIKE. `docs/implementation-plan.md` claims interop with "an independent IKEv2 responder" (strongSwan per `docs/ikev3draft.md`) `[UNVERIFIED: not run]`. | The I/O is blocking `std::net::UdpSocket` (`src/transport.rs`). `EspSa::open(&self)` keeps no replay state (`src/esp.rs:115`, and the crate never mentions "replay"). It has no ECP groups: only X25519 and MODP 1024/2048 on non-constant-time `num-bigint-dig` (`src/crypto.rs:20-106`). Its dependency `rsa` 0.9.10 is affected by [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071) (patched only in ≥0.10), so `cargo deny check advisories` would fail. | **Reference reading only.** The interop lessons are useful: ESN must not appear in an IKE proposal, the MSK halves are `ASK(Magic2)‖ASK(Magic3)`, and the client must refuse to send EAP credentials before the server is authenticated. |
| `fynx-proto` 0.1.0-alpha.3 ([Rx947getrexp/fynx](https://github.com/Rx947getrexp/fynx)) | MIT OR Apache-2.0 | SSH and IPsec in one crate, 22k lines of code. Its README lists "interop_strongswan.rs (10 tests, ignored)" with status "📋 Framework ready". The last code commit was 2025-11-01. | It pulls a large stack (`p256/p384/p521`, `rsa` 0.9, `num-bigint`, `bcrypt-pbkdf`, SSH). No strongSwan run is evidenced. | Do not use. |
| `jkipsec` 0.1.0 | MIT | A **responder** for iOS clients, published as a single drop on 2026-04-15. | Wrong role. | Not relevant. |
| `strongswan` / `strongswan-sys` 0.1.0 (networks-rs) | **GPL-2.0-or-later** | Builds strongSwan 6.1.0 from source. The optional `charon` feature embeds the daemon with "user-space IPsec" (crate README). | This is the FFI path. GPL is banned by `deny.toml`. | Excluded. |
| `ipsec-parser` 0.7.0 (rusticata, last release 2021-09-13), `sawp-ike` 0.14.0 (MIT), `packet-dissector-ike/esp` 0.6.3 | MIT/Apache | Passive parsers. | No initiator, crypto or state. | These could serve as fuzz or test oracles at most. |
| `rsvici`, `rustici` | MIT | VICI clients that control a running charon. | They need a privileged daemon and kernel XFRM, which breaks Mode A. | Not relevant. |
| `xfrmnetlink`, `netlink-packet-xfrm` | MIT/Apache | Linux kernel XFRM. | They violate "no kernel XFRM". | Excluded ([protocol-landscape.md](../../docs/research/protocol-landscape.md)). |
| Omnitun `crates/vpn-ipsec` ([GarageDeveloper/omnitun](https://github.com/GarageDeveloper/omnitun), pushed 2026-12-08) | Apache-2.0 | An IKEv2 initiator (PSK, EAP-MSCHAPv2, client cert; the gateway authenticates by PSK or cert) plus IKEv1/XAuth. ESP is always UDP-encapsulated. It has a strongSwan Docker bench (`interop/strongswan/`) with `reject-*` negative scenarios. It is not published and is coupled to `vpn_core::{Engine, PacketIo, IpsecProfile}`. | IKEv2 non-test code is about 2,530 lines (`ikev2/{consts,keys,message,payload,handshake,runtime,settings,mod}.rs`). Shared modules add about 2,660 (`crypto` 925, `cert` 539, `proposal` 430, `eap` 314, `esp` 170, `transport` 108, `lib` 172), and part of that serves IKEv1. | **Design reference.** Per [omnitun.md](../../docs/research/omnitun.md), we copy no code. |

Sources: the crates.io API (`/api/v1/crates?q={ikev2,ike,ipsec,esp,strongswan}`, `/api/v1/crates/{name}/{version}`), crate tarballs from `static.crates.io`, the GitHub API (`repos/*`, `commits`, `git/trees`), and the RustSec advisory DB `crates/rsa/RUSTSEC-2023-0071.md`.

## 2. Crypto without custom crypto

**ring 0.17.14** was verified in `~/.cargo/registry/.../ring-0.17.14/src` (`agreement.rs:65-68`, `aead/algorithm.rs`, `hmac.rs:129-138`, `digest.rs`, `signature.rs:260-295`).

| IKEv2/ESP need | ring 0.17 | Notes |
|---|---|---|
| AES-128/256-GCM (SK payload per RFC 5282, ESP per RFC 4106) | Yes | **There is no AES-192-GCM**, so we must not offer `aes192gcm16`. |
| ChaCha20-Poly1305 (RFC 7634) | Yes | Optional. |
| PRF_HMAC_SHA2_256/384/512, HMAC-SHA1 | Yes (`HMAC_SHA1_FOR_LEGACY_USE_ONLY`) | SHA-1 is needed only for the NAT-D hash (RFC 7296 §2.23) and MSCHAPv2. The truncated integrity variants (`*_256_128` etc.) are just a truncation of HMAC output. |
| X25519 (group 31), ECP-256/384 (groups 19/20) | Yes, **ephemeral only** (`agree_ephemeral`) | This suits IKE, where every KE is fresh. The IKE KE payload carries `X‖Y` without the `0x04` prefix, and the shared secret is the x-coordinate (RFC 5903 §7, §9). ring returns x and expects `0x04‖X‖Y`, so we add and strip the prefix. **There is no ECP-521.** |
| RSA PKCS#1 v1.5 and PSS with SHA-256/384/512, ECDSA P-256/P-384 (ASN.1), Ed25519: sign and verify | Yes | This covers RFC 7427 (auth method 14), which uses DER `Ecdsa-Sig-Value` and an AlgorithmIdentifier. **RSA with SHA-1 can only be verified, not signed**, so classic auth method 1 signing is not possible. Omnitun notes the same: "ring does not do" RSA SHA-1 signing (`vpn-ipsec/Cargo.toml`). |
| MODP 2048 (group 14, the RFC 8247 **MUST**) | **No** | Options are `crypto-bigint` 0.7 (Apache-2.0 OR MIT, constant-time) or `num-bigint` (not constant-time; Omnitun notes its exponent "cannot be zeroized", `lib.rs`). Not needed for strongSwan; possibly needed for M4 gateways `[UNVERIFIED]`. |
| AES-CBC / AES-CTR (non-AEAD IKE and ESP; AES-CBC is the RFC 8247 **MUST**) | **No** (raw block cipher not exposed) | Use `aes` 0.9 + `cbc` 0.2 (MIT OR Apache-2.0) for production. Not needed for the prototype. |
| MD4, DES (EAP-MSCHAPv2, RFC 2759) | **No** | Use `md4` 0.11 and `des` 0.9 (MIT OR Apache-2.0, RustCrypto, maintained 2026). No RustSec advisories were found for them. Their purpose is legacy compatibility, not security (§6). |
| X.509 path, EKU, SAN, signature over the cert's SPKI | `rustls-webpki` 0.103 (ISC, already in the workspace) | `EndEntityCert::verify_for_usage`, `verify_is_valid_for_subject_name` and `verify_signature(alg, msg, sig)` (`end_entity.rs:103-175`). `KeyUsage::required_if_present(oid)` allows an IKE-specific EKU (`verify_cert.rs:543-565`). |

All of these pass the `deny.toml` allow list. `hmac` 0.12.1, `x25519-dalek` 2.0.1, `chacha20poly1305` 0.10.1 and `x509-parser` 0.18.1 are already in `Cargo.lock`. We must keep one AEAD/DH backend (ring), as M2 did.

### What a stock strongSwan accepts by default

`swanctl.conf` `proposals = default` and `esp_proposals = default` ([swanctl.conf docs](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html)). In `vici_config.c` (`add_default_proposals`, master; same order in 5.9.14 at lines 2130/2572), **IKE lists non-AEAD first and then AEAD, while ESP lists AEAD first**. In `proposal.c` (`proposal_create_default[_aead]`, `add_supported_ike`, `add_supported_ke_methods`):

- The default IKE AEAD proposal is AES-GCM-16/CCM-16 (128/192/256) and ChaCha20-Poly1305, with PRF SHA2-256/384/512 (then AES-XCBC/CMAC). Its KE methods are, in order, ECC ≥128-bit (ecp256/384/521, brainpool, x25519, x448), then modp3072–8192, then modp2048. MODP 1024/1536 and the RFC 5114 groups are excluded.
- The default ESP AEAD proposal is AES-GCM-16 128/192/256 with no ESN. Then comes AES-CBC + HMAC-SHA2. The same list appears in 5.9.14.
- `charon.prefer_configured_proposals = yes` (`conf/options/charon.opt:369`): the responder picks the first of *its* transforms that we offered. If we offer ecp256 and x25519 but send a KE for x25519, the gateway probably answers `INVALID_KE_PAYLOAD` asking for ecp256. The exact order depends on plugin enumeration `[UNVERIFIED]`.

**Recommended client offer.** For IKE, offer one proposal: `ENCR_AES_GCM_16`-256 (then -128), `PRF_HMAC_SHA2_256` (then 384, 512), KE {ECP-256, Curve25519, ECP-384}, and send the KE for ECP-256 first. For ESP, offer `ENCR_AES_GCM_16`-256 (then -128) with `NO_ESN` only. This is the strongSwan string `aes256gcm16-aes128gcm16-prfsha256-prfsha384-prfsha512-ecp256-x25519-ecp384` and `aes256gcm16-aes128gcm16`. It falls entirely inside both the 5.9 and the 6.x defaults, and Omnitun's bench uses `aes256gcm16-prfsha256-ecp256` + `aes256gcm16` against stock Alpine strongSwan (`interop/strongswan/swanctl.conf`).

## 3. Minimum message set for a client

The primary references are RFC 7296 (IKEv2), RFC 4303 (ESP), RFC 4106 (GCM in ESP), RFC 5282 (AEAD in IKE), RFC 3948 (UDP encapsulation), RFC 7383 (fragmentation), RFC 7427 (signature auth) and RFC 5903 (ECP).

| Area | Prototype needs | Source |
|---|---|---|
| Transport | One UDP socket to `gateway:4500` from the start, with every IKE message prefixed by the 4-byte zero **non-ESP marker**. Demultiplex received datagrams: a zero marker means IKE, a single `0xFF` byte means a NAT keepalive (ignore it), and anything else is ESP (non-zero SPI). | RFC 7296 §2.23 "An initiator can use port 4500 for both IKE and ESP … even at the beginning of IKE" (rfc7296.txt l.3540); RFC 3948 §2.2–2.3 |
| Forced NAT-T | §2.23: on port 4500 "sending ESP with UDP encapsulation is not required" *unless a NAT is detected*. Send `NAT_DETECTION_SOURCE_IP` as random or wrong bytes and `NAT_DETECTION_DESTINATION_IP` = SHA-1(SPIi‖0‖IP‖port) of the gateway. The gateway then sees the initiator as NATed and MUST encapsulate. | RFC 7296 §2.23; strongSwan `encap` ("can manipulate the NAT detection payloads", swanctl.conf docs); Omnitun `ikev2/handshake.rs:329-331` |
| IKE_SA_INIT | Request: HDR, SAi1, KEi, Ni (≥ half the PRF key size, 32 bytes), N(NAT_D×2), N(SIGNATURE_HASH_ALGORITHMS) (RFC 7427 §4), and optionally N(IKEV2_FRAGMENTATION_SUPPORTED). Handle **COOKIE** by resending with the cookie notify first (§2.6), and **INVALID_KE_PAYLOAD** by retrying once with the requested group if we offered it (§1.2). The responder's SA must be a subset of our offer. Bound both retries. | RFC 7296 §1.2, §2.6, §2.10; Omnitun `handshake.rs:309-360` |
| Key derivation | SKEYSEED = prf(Ni‖Nr, g^ir). {SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr} = prf+(SKEYSEED, Ni‖Nr‖SPIi‖SPIr). With GCM, SK_a* are empty and SK_e* are key‖4-byte salt (RFC 5282 §7.1). CHILD KEYMAT = prf+(SK_d, Ni‖Nr), initiator→responder first, then responder→initiator; each AES-256-GCM key is 36 bytes (32 + 4 salt, RFC 4106 §8.1). | RFC 7296 §2.13–2.14, §2.17; strongSwan `keymat_v2.c:312-443, 616-649` |
| SK payload | IV(8) ‖ ciphertext ‖ ICV(16). AAD = IKE header through the SK generic header. Nonce = salt ‖ IV, with the IV from a per-SA counter. | RFC 5282 §5 |
| IKE_AUTH (request) | SK{IDi, [CERT], [CERTREQ], [IDr], [AUTH], CP(CFG_REQUEST: INTERNAL_IP4_ADDRESS, INTERNAL_IP4_DNS), SAi2 (ESP, our 4-byte SPI), TSi = TSr = 0.0.0.0/0, N(INITIAL_CONTACT)}. AUTH is omitted for EAP. For PSK, AUTH = prf(prf(PSK, "Key Pad for IKEv2"), RealMessage1 ‖ Nr ‖ prf(SK_pi, IDi')). | RFC 7296 §1.2, §2.15, §2.19, §3.15 |
| IKE_AUTH (response) | IDr, CERT, AUTH (verify before anything else), CP(CFG_REPLY), SAr2, TSi (narrowed to our virtual IP), TSr. Map these to `TunnelConfig`: the address from CP, DNS from CP if present, routes from TSr. MTU is not pushed; configure about 1400 (ESP-GCM-in-UDP overhead is about 63–66 bytes `[UNVERIFIED for exact padding cases]`). | RFC 7296 §2.9, §3.13; ADR 0004 |
| EAP rounds (if EAP) | Response 1 carries IDr, CERT, AUTH and EAP(Identity/Request). Later requests carry SK{EAP}. A final pair of SK{AUTH} messages uses the MSK (or SK_p* for non-key-generating methods) in the same prf construction as PSK. | RFC 7296 §2.16 |
| ESP | Tunnel mode. SPI(4) ‖ Seq(4) ‖ IV(8) ‖ encrypted{inner IP, pad so the trailer ends 4-byte aligned, pad_len, next_header = 4 (IPv4) or 41 (IPv6)} ‖ ICV(16). AAD = SPI ‖ Seq (no ESN). Nonce = salt ‖ IV. Drop packets with `next_header` 59 (dummy). Never wrap the 32-bit sequence number; rekey first. | RFC 4303 §2, §3.3.3; RFC 4106 §3–5 |
| Replay window | RFC 4303 §3.4.3 requires a window of at least 32 and recommends 64. strongSwan defaults to 32 (`charon.replay_window`, `replay_window`). Use 64 to match M2. Update the window only after the ICV verifies. | RFC 4303 §3.4.3; charon.opt:425 |
| Keepalive | A single `0xFF` byte on the 4500 flow every 20 s while the tunnel is idle in the outbound direction. strongSwan's `charon.keep_alive` is 20 s. | RFC 3948 §2.3, §4; charon.opt:285 |
| INFORMATIONAL / DPD | Answer every gateway request (an empty INFORMATIONAL is a liveness check) under the peer's message-ID counter, and cache the last response for retransmits. Act on DELETE for the CHILD SA or IKE SA by ending the session. Disconnect sends SK{D(IKE)}. strongSwan's `dpd_delay` defaults to 0 s (off), but configured gateways probe. | RFC 7296 §1.4, §2.4, §2.8 |
| Retransmission | The initiator owns retransmits: strongSwan's default is 4 s × 1.8^n, 5 tries (charon.opt:435-439). Responses are never retransmitted unprompted. | RFC 7296 §2.1 |
| Rekey and lifetimes | strongSwan defaults to IKE `rekey_time` 4 h with `over_time` at 10 %, and CHILD `rekey_time` 1 h with `life_time` 1.1 h (`vici_config.c:74-79`, swanctl docs). The gateway *itself* initiates rekeys (`CREATE_CHILD_SA` with N(REKEY_SA)), so a prototype without rekey support loses its CHILD SA at ~54–66 min. **The prototype can skip this; production cannot.** | RFC 7296 §1.3, §2.8 |
| Fragmentation | strongSwan sends RFC 7383 fragments (`fragmentation = yes`, `fragment_size = 1280`) only if we announce support. With an ECDSA P-256 gateway cert in the lab, IKE_AUTH stays below 1280 bytes `[UNVERIFIED: not measured]`, and the OS reassembles IP fragments for a UDP socket anyway. Defer it to production, where RSA chains, real paths and fragment-dropping NATs make it necessary. | RFC 7383; charon.opt:165 |
| Not needed | IKEv1, MOBIKE, transport mode, AH, IPComp, ESN, PFS in IKE_AUTH (no KE is possible there), multiple CHILD SAs, IPv6 inner, RFC 9370 multiple key exchanges. | |

## 4. Authentication options and cost

| Method | Extra crypto | Code cost `[UNVERIFIED estimate]` | Real-world use | Notes |
|---|---|---|---|---|
| Gateway certificate, RFC 7427 (method 14), ECDSA P-256 / RSA PKCS#1 or PSS SHA-256 | none (ring + webpki) | ~300–400 lines: AlgorithmIdentifier parse, signed octets, verifier | Required by every EAP deployment (RFC 7296 §2.16 l.7037 "MUST also use a public-key-based authentication of the server"); the default for strongSwan, iOS, Windows and Android remote access | `charon.signature_authentication = yes` by default. We also need the classic methods 1/9/10 for **verify** in production (strongSwan with `-classic` in Omnitun's bench). |
| Client certificate (method 14) | none (ring signs) | +~150 lines | Enterprise, machine tunnels | The key handling mirrors M2. |
| PSK (mutual) | none | ~60 lines, the same prf code that the EAP MSK AUTH uses | Site-to-site, simple FortiGate setups | This is weak for remote access (§6). It is nearly free because the MSK AUTH reuses it. |
| EAP-MSCHAPv2 | MD4, DES, SHA-1 (`md4`, `des`, ring SHA-1) | ~300 lines (EAP framing, RFC 2759, RFC 3079 MSK; Omnitun `eap.rs` is 314) | **The dominant remote-access method**: Windows/iOS/Android native and FortiClient IKEv2 ("FortiClient IKEv2 only supports initiating EAP-MSCHAPv2 and EAP-TTLS", [Fortinet community](https://community.fortinet.com/t5/FortiGate/Technical-Tip-FortiOS-IKEv2-EAP-user-authentication-operation/ta-p/418199)) | It is key-generating, so its MSK binds the final AUTH. The crypto is legacy, so it is only safe inside an IKE SA whose gateway cert has already been verified. |
| EAP-TLS | rustls (already used by M2, `tls12` feature) | ~400 lines: EAP-TLS framing with L/M/S fragmentation, sans-IO rustls, MSK via `export_keying_material("client EAP encryption", None)` for TLS 1.2 (RFC 5216 §2.3) or the RFC 9190 exporter for 1.3 | Niche, certificate-heavy enterprises | strongSwan defaults to `charon.tls.version_max = 1.2` (charon.opt:556), so TLS 1.2 is mandatory. Weaker case than client cert auth in IKE directly. |
| EAP-TTLS (PAP inner) | rustls | ~500 lines | FortiGate with LDAP or FortiToken (FortiOS 7.4.9+, FortiClient 7.4.4+) | This is an M4 item. |
| EAP-MD5 | MD5 | ~80 lines | Rare | It is not key-generating and vulnerable to offline dictionary attacks (RFC 7296 §2.16). **Do not implement.** |

**Recommended prototype envelope:**

- The gateway authenticates with an RFC 7427 certificate signature, chained to the profile CA with IDr bound to the certificate (§6).
- The client authenticates with **EAP-MSCHAPv2**, the path M4 needs, or with PSK. PSK costs almost nothing and serves as the first live checkpoint, because it isolates key derivation from EAP.
- Client certificates, EAP-TLS and EAP-TTLS wait for production or M4.
- A PSK-authenticated *gateway* combined with EAP is refused, following RFC 7296 §2.16 and Omnitun's `lib.rs` security note.

## 5. Effort, tests, stop conditions

**Size.** The estimate is for one engineer, based on Omnitun's module sizes (§1), `ryke`, and our M2 result. M2 was estimated at 1,200–1,600 lines and came in at about 2,200 non-test lines (ADR 0006 Result), so the M2 calibration factor is about 1.5.

| Module | Lines (non-test) |
|---|---|
| Wire: header and payloads (SA, KE, Ni, N, ID, CERT, CERTREQ, AUTH, CP, TS, SK, EAP, D) with strict bounds | 650–850 |
| Keys: prf/prf+, SKEYSEED, CHILD KEYMAT, SK seal/open, ECDH via ring | 250–350 |
| Auth: PSK/MSK AUTH, RFC 7427 verify, webpki verifier with IDr binding | 350–450 |
| EAP Identity + MSCHAPv2 | 250–350 |
| ESP + UDP demux + replay window + keepalive | 250–300 |
| Handshake state machine: cookie, INVALID_KE, EAP rounds, retransmits | 450–600 |
| Driver: tokio task, timers, responder side of INFORMATIONAL/DELETE, packet channel, `TunnelConfig` | 350–450 |
| Config, errors, `VpnError::Rejected` mapping, feature gate | 100–150 |
| **Total** | **~2,650–3,500**, plus about 2,500 lines of tests and harness |

The effort is **2–3 engineer-weeks unassisted** for the prototype. **Production adds 6–10 weeks:** CREATE_CHILD_SA as responder and initiator plus IKE SA rekey, RFC 7383, classic auth methods, AES-CBC + HMAC and MODP-2048 (constant-time), client cert auth, EAP-TLS/TTLS, IPv6 inner traffic, MOBIKE or rebinding, parser fuzzing, and an Omnitun-style scenario matrix. All of these figures are `[UNVERIFIED forecast]`.

**Test strategy.**

1. Offline known-answer tests: RFC 4231 (HMAC-SHA2), RFC 7748 §5.2 (X25519), **RFC 5903 §8** (ECP-256/384 KE payload encodings and shared secret in IKE form), RFC 2759 §9.2 (MSCHAPv2 NT-Response / Authenticator Response), RFC 3079 §3.5 (MSK derivation sample) `[UNVERIFIED that §3.5 covers the exact MSK layout]`, and RFC 7634 Appendix A if ChaCha20 is added. There are no RFC 7296 transcript vectors, so prf+ is tested through these and the next step.
2. **strongSwan as a key oracle.** At `ike 4` / `chd 4`, `keymat_v2.c` logs the DH secret, nonces, SKEYSEED, Sk_d/ai/ar/ei/er/pi/pr and the CHILD encryption keys (`DBG4` at lines 309-443, 616-649). One captured lab run gives a known-answer test for the whole key schedule. That closes the gap ADR 0006 recorded for M2 ("the live runs are the only independent evidence"). Whether Alpine's stock build includes the level-4 output is `[UNVERIFIED: not run]`. The `save-keys` plugin, which writes Wireshark tables, is **not** enabled in Alpine's 6.1.0 APKBUILD (no `--enable-save-keys`), so it would need a custom build.
3. Unit tests for the parser bounds, the replay window, the state machine against recorded strongSwan transcripts, and negative auth: an untrusted CA, an IDr/SAN mismatch, PSK AUTH where a cert is expected, EAP before AUTH verification, and a wrong PSK. These mirror Omnitun's `reject-*` scenarios.
4. Live lab: stock strongSwan (Alpine `strongswan` 6.1.0, or 5.9.x for the floor) with `swanctl` and default proposals, a virtual-IP pool, and an echo server on the gateway's inside address. Run it in the **M2 VM**, not on the dev host. Kernel XFRM state lives in the container's network namespace, but loading `esp4`/`xfrm_user` modules is a host change that `scripts/interop/host-snapshot.sh` does not record (it covers routes, addresses, links, resolv.conf and tun only). Client and gateway must share one Docker network: Omnitun reports that Docker Desktop port forwarding on macOS "loses UDP-encapsulated ESP (it changes the source port between datagrams)" (`interop/strongswan/README.md`).
5. Oracle first: a stock strongSwan client container connects to the lab gateway before our client is tried, as M2 did with the `openvpn` oracle.

**Stop conditions.** Each is recorded in the ADR as "a documented reason to stop":

1. The gateway sends raw ESP (protocol 50) despite the forced NAT detection, so UDP encapsulation cannot be obtained without privileges.
2. The stock gateway rejects an RFC-following initiator after the oracle client passed, and logs at `ike 4` do not isolate the cause within the budget.
3. strongSwan's RFC 7427 signatures cannot be verified with ring/webpki algorithms, which would require new signature crypto.
4. The lab cannot host the gateway with the host snapshot unchanged.

## 6. Security concerns

- **Gateway identity.** Verify in this order: chain to the *profile* CA (not system roots); check the profile's expected gateway identity against **both** IDr and the certificate (`verify_is_valid_for_subject_name` for an FQDN or IP SAN, or an exact subject DN for `ID_DER_ASN1_DN`); then verify the AUTH signature over the responder's signed octets with that certificate's key. Trusting IDr alone lets anyone holding a certificate from the same CA impersonate the gateway, which is the IKE analogue of the M2 EKU issue (ADR 0006 Consequences). Require serverAuth or IKE-intermediate EKU via `required_if_present` by default `[UNVERIFIED: which EKUs common gateway certs carry]`. This verifier goes on the M5 review list.
- **Credential firewall.** Do not send any EAP response or client AUTH until the responder's AUTH and certificate are verified. Refuse an AUTH method other than the profile's. This blocks a PSK-for-certificate downgrade, and it blocks RFC 5998 EAP-only auth unless it is explicitly configured. `ryke` documents adding this after an adversarial review (`docs/implementation-plan.md` M4b).
- **PSK weakness.** The initiator sends its AUTH first (in IKE_AUTH), so an active attacker posing as the gateway receives prf(prf(PSK, pad), known octets) and can run an offline dictionary attack on the PSK (RFC 7296 §2.15 warns against password-derived PSKs). A group PSK shared by all users also lets any user impersonate the gateway. For these reasons, PSK is allowed only for gateway-to-client mutual PSK with a high-entropy key, and never as gateway auth for EAP.
- **MSCHAPv2.** Its NT-Response falls to a 2^56 DES search, so it is only as safe as the IKE SA around it. That makes gateway certificate verification non-negotiable.
- **Downgrade.** Message 1 and message 2 (including both SA payloads) are covered by AUTH (§2.15 signed octets), so changing a proposal is detected at AUTH. A forged INVALID_KE_PAYLOAD can still push the client to any group it *offered*, so we offer only strong groups (no MODP < 2048, no 3DES) and allow at most one retry. CHILD SA proposals travel encrypted.
- **DoS.** IKE_SA_INIT responses and notifies are unauthenticated: a spoofed NO_PROPOSAL_CHOSEN or INVALID_KE can abort or redirect the attempt. Per §2.21.1, the client keeps waiting briefly for a genuine response before failing. Bound cookie, INVALID_KE and EAP rounds, message size, and (later) fragment reassembly memory. ESP checks the replay window before decrypting and updates it only after the ICV verifies. Pin the gateway address and port, and ignore datagrams from elsewhere.
- **Nonce and IV reuse.** Generate the GCM IV from a strictly increasing per-SA counter for both SK and ESP, never at random, and fail closed before the 32-bit ESP sequence number wraps.
- **Key hygiene.** `zeroize`/`secrecy` the PSK, password, NT hash, SK_* and KEYMAT. Copies inside ring cannot be cleared; this is the same limit as M2.

## Limitations of this research

- Nothing was compiled or run. The interop claims of `ryke`, `fynx-proto` and Omnitun were read, not tested.
- The strongSwan defaults were read from source and docs. The negotiated KE order under `prefer_configured_proposals` depends on the plugin load order and was not observed.
- The FortiGate defaults (DH groups, proposals, vendor deltas) were not researched beyond the EAP-method support statement. That belongs to M4.
- The line counts are extrapolated from reference implementations and the M2 result, not designed module by module.
- The Windows/macOS handling of UDP 4500 with connected sockets and IP-fragment reassembly was not checked.

## Unresolved questions

1. Should the prototype's client auth be EAP-MSCHAPv2 (M4-relevant, adds `md4`/`des`) or PSK only, with EAP deferred? The roadmap scope says "EAP options", which this report reads as covering EAP-MSCHAPv2 in M3. This is a user decision.
2. Should MODP-2048 (the RFC 8247 MUST) and AES-CBC be in M3 production scope, or only in M4 once FortiGate defaults are known?
3. Does the M3 lab reuse the M2 VM, or is a Docker-on-host lab acceptable if the host snapshot is extended (for example with `lsmod`, which a non-root user can read; `ip xfrm` needs CAP_NET_ADMIN)?
4. What is the crate name (`vpn-ikev2` or `vpn-ipsec`)? Is it feature-gated like `openvpn`?

Status: DONE_WITH_CONCERNS
Summary: No Rust IKEv2 initiator crate is adoptable (ryke is MIT but single-author, inactive, has no ESP replay window and carries RUSTSEC-2023-0071; strongswan-sys is GPL; the rest are parsers or responders). A native initiator on ring + rustls-webpki is feasible without custom crypto, needing only RustCrypto md4/des for EAP-MSCHAPv2. Forcing UDP encapsulation by sending a wrong NAT_DETECTION_SOURCE_IP from port 4500 is the key interop requirement, and the prototype is about 2,650–3,500 lines (2–3 weeks).
Concerns/Blockers: The effort and the lab assumptions (strongSwan level-4 key logging in the stock Alpine build, KE selection order, IKE_AUTH size under 1280 bytes) are unverified until the first live run, and the prototype auth envelope (EAP-MSCHAPv2 vs PSK) needs a user decision.
