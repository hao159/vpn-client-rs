# OpenVPN production features: renegotiation, tls-crypt, auth-user-pass, .ovpn profiles

Date: 2026-12-11. This is read-only research and no project code was changed. It builds on `plans/reports/researcher-261207-2324-openvpn-rust-native.md` and does not repeat it.

Sources were read from shallow clones:
- `OpenVPN/openvpn` branch `release/2.6` at commit `d242e41` (its `version.m4` reads 2.6.23, the same version as the lab server). Links are labelled **[26]**.
- `release/2.7` at commit `04ff970` (2.7.10), labelled **[27]**.
- `OpenVPN/openvpn-rfc` at commit `a58b36f`, labelled **[rfc]**.
- `OpenVPN/openvpn3` at commit `53d0deb`, labelled **[ov3]**.

Line numbers refer to those commits. Two tls-crypt known-answer vectors were checked independently with Python `hmac` and the `openssl enc -aes-256-ctr` command (§2.5).

## Bottom line

1. **Implement in this order: renegotiation, then auth-user-pass with auth-token, then tls-crypt v1, then `.ovpn` import.** Every stock server ends a tunnel that cannot renegotiate. Today ours ends after 3240–3600 s, because `control.rs:290-295` treats `SOFT_RESET_V1` as fatal. The other three features are opt-in server settings.
2. **Renegotiation is the largest change**, at about 500–700 lines and 4–6 days. A renegotiation is a fresh TLS session with a fresh reliability layer and fresh data keys on the same session ids. Our single `reliable`/`tls`/`data` instance has to become a set of up to three key slots indexed by `key_id`. rustls needs nothing new: one `ClientConnection::new` per `key_id`, then `export_keying_material` on that connection.
3. **One correction to the brief: a 2.6 client applies no random jitter by default.** The automatic 10 % jitter applies on the server only, in both 2.6 and 2.7. A client gets jitter only from an explicit `reneg-sec max min`.
4. **tls-crypt v1 is small and fully testable offline.** It is about 250–350 lines and 2–3 days. Two upstream vectors reproduce exactly. The workspace already has `aes` 0.9; adding `ctr` 0.10 is enough.
5. **auth-user-pass is small, but the renegotiation details matter.** It is about 200–300 lines and 2–3 days. The password, or the pushed auth-token, is re-sent in every key-method-2 exchange. The server also pushes an unsolicited `PUSH_REPLY,auth-token …` after each renegotiation, and the client must accept it.
6. **No `.ovpn` parser crate is usable, so write one.** It is about 400–600 lines including the directive table and a fuzz target, and 3–4 days. `ovpnfile` dates from 2017 and depends on `regex` 0.2 and `error-chain`. `corevpn-config` only generates profiles. Every directive should be classified the way OpenVPN 3 does it, and unknown directives should fail.

## 1. Renegotiation

### 1.1 Who initiates

- **Defaults.** In 2.6, `reneg-sec` is 3600, `reneg-bytes` is -1 (off), `reneg-pkts` is 0 (off), `hand-window` is 60 and `tran-window` is **3600 (confirmed)** ([26] `options.c:877-881`, [link][o877]). 2.7 has the same values ([27] `options.c:881-884`, [link][o27]).
- **Jitter.** When no `min` is given, the jitter is `mode != MODE_SERVER ? 0 : random % (reneg_sec/10)` ([26] `init.c:3278-3291`, [link][init]). The man page agrees: servers renegotiate somewhere in 3240..3600 s, and clients at exactly 3600 s ([26] `renegotiation.rst:26-52`, [link][rst]). The same code is in [27] `init.c:3302-3309` ([link][init27]).
- **Either side can trigger.** The side whose limit fires first starts the renegotiation (`renegotiation.rst:44-52`). A side triggers on any of four conditions ([26] `ssl.c:3127-3143`, [link][trig]):
  - `now >= ks->established + reneg_sec`;
  - bytes or packets over their limits;
  - the outgoing packet id at or above `0xFF000000` ([26] `packet_id.h:53`).
- **SWEET32 limit.** For ciphers with 64-bit blocks only, `reneg-bytes` defaults to 64 MB ([26] `ssl.c:293-304`).
- **2.7 adds an AEAD usage-limit trigger.** For AES-GCM it fires at q+s ≤ 2^36−1 ([27] `ssl.c:3003-3050`, `crypto.c:345-370`). Our client should add both the packet-id and the AEAD triggers. `data.rs:122` currently errors instead.

### 1.2 Wire flow

The flow below is the same whichever side starts it ([26] `ssl.c:1945-1958` `key_state_soft_reset`, `ssl.c:982-1040` `key_state_init`; [rfc] lines 1220-1263).

1. **The initiator starts a new key slot.** It moves the primary key slot to "lame duck" with `must_die = now + tran-window`, freeing any older lame duck. It then creates a new primary slot:
   - The new `key_id` is the next one in the sequence 1..7, and after 7 it wraps to 1. Zero is used only by the first session ([26] `ssl.c:1001-1010`; [rfc] 1107-1114).
   - The slot has a **new reliability layer**, so message ids restart at 0 ([26] `ssl.c:1015-1031`).
   - It has a new data-channel replay state and a new TLS object.
   - The **session ids are unchanged** in both directions (`ks->session_id_remote = ks_lame->session_id_remote`).
   - Its first reliable message is `P_CONTROL_SOFT_RESET_V1` with an empty payload. `initial_opcode` becomes `SOFT_RESET_V1` for every slot after the first ([26] `ssl.c:995-997`, `2598-2612`).
2. **The responder mirrors it.** It reacts to a `SOFT_RESET_V1` only when its current key is at `S_GENERATED_KEYS`. It performs the same soft reset and sends its own `SOFT_RESET_V1` ([26] `ssl.c:3926-3944`).
3. **Key ids must match.** Any control packet whose `key_id` differs from the local expectation is rejected with "local/remote key IDs out of sync" ([26] `ssl.c:4025-4032`).
4. **TLS runs a full handshake.** The client is always the TLS client and sends a new ClientHello in `CONTROL_V1` under the new `key_id`. The server turns off tickets, its session cache and TLS-level renegotiation (`SSL_OP_NO_TICKET`, `SSL_SESS_CACHE_OFF`, `SSL_OP_NO_RENEGOTIATION`; [26] `ssl_openssl.c:320-342`). The handshake is therefore a full one with the client certificate again. Our `tls.rs:217` already disables resumption.
5. **The server checks identity again.** It refuses a common name or certificate that differs from the first session ([26] `ssl_verify.c:1787-1810`). It also refuses a different username ([26] `ssl_verify.c:141-182`).
6. **Key method 2 runs again**, including username/password or the auth-token, and peer-info (§3).
7. **No `PUSH_REQUEST` follows** ([rfc] 1248-1251). Once the session is connected, keys are generated as soon as the new slot is `S_ACTIVE` and authenticated, using the cipher that was already negotiated ([26] `ssl.c:3451-3476`).
8. **TLS-EKM comes from the new TLS session.** `key_state_export_keying_material` exports from `session->key[KS_PRIMARY].ks_ssl` with the label `EXPORTER-OpenVPN-datakeys` and no context ([26] `ssl_openssl.c:161-176`, `ssl.c:1583-1594`). In rustls this is `export_keying_material(out, label, None)` on that key's own `ClientConnection`. That API fails until the handshake is complete ([docs.rs rustls 0.23.48][rustls]).

### 1.3 Which key encrypts and decrypts

- **Sending.** `tls_select_encryption_key` scans the primary slot, then the lame duck, then the lame-duck session ([26] `ssl.c:4112-4134`; scan order in `ssl_common.h:699-716`). Among keys that are `S_GENERATED_KEYS` and authenticated, it prefers an older key until the new key passes its `auth_deferred_expire`. That moment is the handshake start plus `min(hand-window, reneg-sec/2)` ([26] `ssl.c:2579-2590`, `2608-2609`). The code itself calls this a "hidden state transition from secondary to primary key" ([26] `forward.c:219-223`).
  - So a stock peer keeps sending under the old key for up to 60 s after a renegotiation starts. With `reneg-sec 60`, that is 30 s.
  - **Copy this rule exactly.** A receiver accepts a `key_id` only after its own copy of that key is generated *and authenticated* ([26] `ssl.c:3627-3651`). Switching early would drop packets whenever the server defers authentication.
- **Receiving.** The receiver looks up the key by `key_id` among the three slots. Each slot has its own replay window.
- **Retirement.** The lame duck dies at `must_die` (`tran-window`, [26] `ssl.c:1316-1339`, `3145-3150`) or at the next soft reset. In steady state there are therefore at most two keys.

### 1.4 Failure handling

- **Deadline.** A handshake that has not reached `S_ACTIVE` within `hand-window` becomes an error ([26] `ssl.c:2945-2950`).
- **What 2.6 does next.** It keeps a lame duck that still has keys by moving it to the `TM_LAME_DUCK` session slot, unless `single-session` is set. It then re-initialises the active session, which means a new session id and a new hard reset ([26] `ssl.c:3414-3440`).
- **Recommendation.** On a renegotiation timeout or a TLS error, keep forwarding on the lame-duck key and start a full reconnect. The reconnect is the existing connect path. A separate in-place re-handshake path is not worth having.
- **When the client does not renegotiate.** This is inferred from the code and was not tested. The server's new slot fails after `hand-window`. The old key survives as a lame duck until `tran-window` (3600 s), because a key at or above `S_ACTIVE` suppresses the hard error ([26] `ssl.c:3520-3531`). Our client does not reach that point today, because it aborts on the first `SOFT_RESET_V1`.

### 1.5 Dynamic tls-crypt (IV_PROTO bit 9)

When the client advertises `IV_PROTO_DYN_TLS_CRYPT` (1<<9), control packets with `key_id > 0` are wrapped with tls-crypt keys derived from EKM:
- The label is `EXPORTER-OpenVPN-dynamic-tls-crypt`. The result is XORed with any static tls-auth or tls-crypt key ([26] `tls_crypt.c:99-142`, `ssl_pkt.h:308-322`, `ssl.c:1811-1820`, `ssl.c:2146-2149`).
- The server enables this only when the client sets the bit ([26] `multi.c:1843-1845`).
- **Our client sets bits 1 and 3 only** (`control.rs:47-49`), so renegotiation packets stay unwrapped. Advertise bit 9 only after tls-crypt exists. At that point it costs about 30 lines.

### 1.6 Complexity and risks

The work is about 500–700 lines plus tests, or 4–6 days. It consists of:
- `KeySlot { key_id, reliable, tls, data, state, timers }`;
- the selection rule above;
- re-running key method 2;
- triggers on the client side;
- buffering ACKs for a `key_id` that has just been retired.

The risks, in order:
1. Getting the send-key switch timing wrong, which causes silent loss.
2. Retransmits and ACKs that straddle two `key_id`s.
3. Timers that the bounded packet channel stalls (ADR 0004).
4. A wrong `key_id` wrap (7→1, never 0).

## 2. tls-crypt (v1)

### 2.1 Key file

- **Format.** The header is `-----BEGIN OpenVPN Static key V1-----` and the footer `-----END OpenVPN Static key V1-----` ([26] `crypto.c:1162-1163`). Between them are hex digits, and whitespace is ignored. Any other character is fatal, and reading stops after 256 bytes ([26] `crypto.c:1174-1340`). tls-crypt requires both 128-byte keys ([26] `crypto.c:1138`).
- **Layout.** `keys[i] = {cipher[64], hmac[64]}` ([26] `crypto.h:149-155`). AES-256 uses the first 32 bytes of `cipher`, and HMAC-SHA256 uses the first 32 bytes of `hmac`.
- **Direction.** A client uses `KEY_DIRECTION_INVERSE`, so it sends with `keys[1]` and receives with `keys[0]` ([26] `tls_crypt.c:62-75`, `crypto.c:1506-1532`). So the client's outgoing Ke is file bytes 128..160 and its outgoing Ka is bytes 192..224. tls-crypt needs no `key-direction` ([26] `tls-options.rst:459-460`). The profile can supply the key inline as a `<tls-crypt>` block ([26] `inline-files.rst:4-8`).

### 2.2 Wire format

Every control packet, `ACK_V1` included, has this layout ([26] `tls_crypt.h:48-95`, `tls_crypt.c:146-320`, `ssl_pkt.c:120-165`; [rfc] 402-500):

```
[op<<3|key_id][own session_id 8][packet_id 4][net_time 4][tag 32][AES-256-CTR( ack_len | acks | peer_sid if acks | message_id (absent in ACK_V1) | payload )]
tag = HMAC-SHA256(Ka, op|sid|packet_id|time || plaintext);  IV = tag[0..16]
```

- Each packet carries 40 extra bytes, which reduces the control payload budget.
- When unwrapping, decrypt first, then compare the HMAC in constant time.

### 2.3 Replay protection

- A separate packet-id counter called `TLS_WRAP` exists per session. It uses the long form (id plus time), starts at 1, and **continues across renegotiations** with the static key ([26] `ssl.c:1183-1191`).
- On receipt, the replay window (default 64 packets / 15 s) is checked after authentication ([26] `tls_crypt.c:297-307`).

### 2.4 Hard reset with tls-crypt, and tls-crypt-v2

- **`HARD_RESET_CLIENT_V2` with tls-crypt.** It is wrapped like every other packet. The 2.6 server validates it statelessly before allocating any state ([26] `test_pkt.c:249-292`). The server's `HARD_RESET_SERVER_V2` is wrapped with the server's outgoing key, `keys[0]`.
- **tls-crypt-v2 (out of scope).** It uses `HARD_RESET_CLIENT_V3` (opcode 10) with a wrapped client key `WKc` appended in the clear, plus `CONTROL_WKC_V1` (opcode 11). It also uses a different PEM type ([26] `ssl_pkt.h:55-59`, `doc/tls-crypt-v2.txt:94-135`). Treat it as a later candidate.

### 2.5 Test vectors (verified)

- **Static key.** The vector is the static key plus `client_reset_v2_tls_crypt`, 54 bytes ([26] `tests/unit_tests/openvpn/test_pkt.c:76-118`). Decrypting with `keys[1]` gives plaintext `00 00000000` (no ACKs, message id 0) and a matching tag. `keys[0]` fails.
- **Dynamic key.** EKM is mocked as 256 × `0xba` ([26] `test_tls_crypt.c:43-49`). Wrapping `"1234567890"` with packet id 1 and time 0 gives `0000000100000000e319277f…06a7` ([26] `test_tls_crypt.c:257-321`). I reproduced it byte for byte.
- **Behavioural cases.** Loopback, zero-length, maximum-length and replay cases are in [26] `test_tls_crypt.c:325-450`.

### 2.6 Crates

- `ring::hmac` provides HMAC-SHA256.
- `aes` 0.9 is already a workspace dependency (`Cargo.toml:20`, used by vpn-ipsec).
- Adding `ctr` 0.10.1 (MIT OR Apache-2.0, released 2026-05-20, crates.io API) gives AES-256-CTR. It is in the same `cipher` 0.5 family as the `cbc` 0.2 already in the workspace.

### 2.7 Complexity and risks

It is about 250–350 lines, or 2–3 days. The risks are:
- the replay window that uses time;
- the 40-byte overhead in the control-packet size calculation;
- remembering that ACK-only packets consume tls-crypt packet ids.

## 3. auth-user-pass

### 3.1 Encoding in key method 2

- **Strings.** Each string is a `u16` length that **includes the NUL**, followed by the bytes and the NUL ([26] `ssl.c:1980-1996`). An absent username or password is written as `u16 0` with no bytes ([26] `ssl.c:1970-1977`). The draft says "a single zero byte" ([rfc] 1562-1566), but the code wins. The draft also says the strings are UTF-8.
- **Length limit.** The server limit is `USER_PASS_LEN`: 128 without PKCS#11 and 4096 with it ([26] `misc.h:65-70`). The lab's Alpine 2.6.23 build does not pass `--enable-pkcs11` ([Alpine APKBUILD][apk] lines 78-89), and the default is off ([26] `configure.ac:128-131`). **The lab therefore accepts at most 127 bytes.**
  - Longer values produce `AUTH_FAILED` with "Username or password is too long" ([26] `ssl.c:2468-2479`).
  - Missing credentials are a hard error unless `auth-user-pass-optional` is set ([26] `ssl.c:2482-2491`).
- **What the client writes.** It sends the password, or the auth-token if one exists, in **every** key method 2 exchange, and remembers the username for the token ([26] `ssl.c:2281-2330`).

### 3.2 AUTH_FAILED

- **When the server sends it.** It sends `AUTH_FAILED[,reason]` as a control message in two cases:
  - in reply to `PUSH_REQUEST` after a failed authentication ([26] `push.c:961-971`, `396-430`);
  - proactively when authentication fails on an already authenticated tunnel ([26] `forward.c:196-203`, `ssl.c:3556`).
- **Forms.** `AUTH_FAILED,SESSION:…` (purge the token), `AUTH_FAILED,TEMP[…]` and `CRV1:` ([rfc] 2500-2530; [26] `push.c:50-120`).
- **Recommendation.**
  - Treat `AUTH_FAILED` as a fatal authentication error.
  - The exception is when an auth-token was in use: then drop the token and reconnect once with the password, as 2.6 does ([26] `push.c:78-89`; `client-options.rst:47-49`).
  - Do not set IV_PROTO bit 8 (`AUTH_FAIL_TEMP`) until TEMP is handled ([26] `ssl.h:105`).

### 3.3 auth-token

- **Initial push.** The server pushes `auth-token X` in `PUSH_REPLY`, optionally with `auth-token-user <base64>` ([26] `push.c:588-603`; `client-options.rst:15-59`).
- **Validation with `auth-gen-token`.** The server validates the token itself, and on renegotiation the verify script does not run ([26] `server-options.rst:11-60`).
- **Token refresh.** After each renegotiation (`key_id != 0`), the server sends an **unsolicited `PUSH_REPLY,auth-token NEW`** ([26] `ssl.c:3471-3476`, `auth_token.c:483-502`, `push.c:755-771`). The client must accept a `PUSH_REPLY` after setup and update only the token. The push digest ignores `auth-token`, `auth-token-user` and `peer-id` ([26] `push.c:1007-1018`).
- **Without `auth-gen-token`.** The verify script runs again on each renegotiation with the original password. The client must keep the password in memory, held in a zeroizing type.
- **`auth-nocache`.** It purges the password after use ([26] `ssl.c:2325-2326`; `generic-options.rst:10-20`). A non-interactive client then fails at the next renegotiation (`generic-options.rst:176-179`). Either support re-prompting through the CLI or refuse `auth-nocache` together with a file or inline password.

### 3.4 Challenge protocols (summary; out of scope)

- **Static challenge.** The client sends the password `SCRV1:<b64 password>:<b64 response>`.
- **Dynamic CRV1.** The server returns `AUTH_FAILED,CRV1:flags:state_id:b64user:text`. The client reconnects with the password `CRV1::state_id::response` ([26] `doc/management-notes.txt:1239-1367`).
- **Recommendation.** Refuse `static-challenge` and report CRV1 as a clear "challenge authentication not supported" error. `AUTH_PENDING` and web authentication are also out of scope.

### 3.5 Lab server configuration

Add these lines on top of `scripts/interop/m2-server.conf`. A plugin is not needed: PAM ships as the separate `openvpn-auth-pam` package (APKBUILD line 10).

```
script-security 2
auth-user-pass-verify /etc/openvpn/auth.sh via-file
# auth.sh: u=$(sed -n 1p "$1"); p=$(sed -n 2p "$1"); echo "$u" >> /tmp/auth.log
#          [ "$u" = vpnrs ] && [ "$p" = "$EXPECTED" ] && exit 0
#          echo "bad credentials" > "$auth_failed_reason_file"; exit 1
```

- `auth_failed_reason_file` is documented at `script-options.rst:63-110`.
- For the auth-token variant, add `auth-gen-token`. **The renewal period defaults to `reneg-sec` and must be at least twice `hand-window`, or the server refuses to start** ([26] `options.c:2692-2698`, `3851-3854`). So `reneg-sec 60` needs `hand-window 25`.

### 3.6 Complexity and risks

It is about 200–300 lines, or 2–3 days. The risks are:
- how long credentials stay in memory;
- the unsolicited `PUSH_REPLY` handling;
- how the CLI and secret store supply a password.

A password-only profile, where the server uses `verify-client-cert none`, also needs a rustls config with no client certificate. That change is small.

## 4. `.ovpn` profile format

### 4.1 Syntax

- **Lines.** Each line is one directive followed by arguments separated by whitespace. A leading `--` is stripped ([26] `options.c:5160`). Single and double quotes are supported, and backslash escapes apply outside single quotes. `#` and `;` start comments ([26] `generic-options.rst:83-111`; `options.c:4986+`).
- **Limits.** A line holds at most 256 characters and 16 parameters ([26] `options.h:52,58`). A UTF-8 BOM is skipped ([26] `options.c:5343-5346`).
- **Inline blocks.** A block opens with a `<tag>` line holding nothing else and closes with `</tag>`, which may have leading whitespace ([26] `options.c:5202-5269`).

### 4.2 Directives to accept (minimal set)

- `client` (which means `pull` plus `tls-client`), `pull`, `tls-client`.
- `dev tun`.
- `proto udp|udp4|udp6`, `remote host [port] [udp*]`, with failover in the listed order; `port`; `nobind`.
- `<ca>`, `<cert>`, `<key>` and `<tls-crypt>`, inline or as file paths. File paths are resolved relative to the profile and read once.
- `verify-x509-name` with the types `name`, `name-prefix` and `subject` (default `subject`; [26] `tls-options.rst:636-660`).
- `remote-cert-tls server`.
- `cipher`, `data-ciphers` and `data-ciphers-fallback`. Fail when the intersection with our ciphers is empty.
- `auth-user-pass [file|inline]`, `auth-nocache`, `auth-retry none|nointeract`.
- `reneg-sec`, `hand-window`, `tran-window`, `tls-version-min`.

### 4.3 Directives to ignore with a warning

The policy follows OpenVPN 3 ([ov3] `cliopt.hpp:688-880`, `1175-1200`):
- `persist-key`, `persist-tun`, `resolv-retry`, `verb`, `mute`;
- `keepalive`, `explicit-exit-notify`, `auth` (has no effect with AEAD), `key-direction` (when tls-auth is absent), `sndbuf`/`rcvbuf`;
- scripts and plugins (`up`, `down`, `script-security`, `plugin`). OpenVPN 3 also ignores these with a warning.
- Directives named by `ignore-unknown-option`, and directives prefixed with `setenv opt` ([26] `generic-options.rst:230-245`; `script-options.rst:345-368`).

### 4.4 Directives to refuse with a clear error

- `proto tcp*` (until TCP exists), `dev tap`;
- `tls-auth`, `tls-crypt-v2`, `secret`;
- `compress`/`comp-lzo` with a real algorithm;
- `pkcs12`, `pkcs11-*`, `cryptoapicert`;
- `static-challenge`;
- `http-proxy`, `socks-proxy`, `fragment`;
- `<connection>` blocks ([26] `connection-profiles.rst:10-74`);
- server-only or peer-to-peer directives (`tls-server`, `server`, `ifconfig`, `secret`);
- `peer-fingerprint`, `verify-hash`, `tls-verify`;
- options that may only be pushed (`ifconfig`, `route-gateway`, `peer-id`; [ov3] `cliopt.hpp:821-836`);
- **any other unknown directive.**

### 4.5 Existing crates

| Crate | License | State | Verdict |
|---|---|---|---|
| `ovpnfile` 0.1.2 ([crates.io][ovpnfile]) | MIT/Apache-2.0 | Last release 2017-05-27. Targets the 2.4 option set. Depends on `regex` 0.2 and `error-chain` 0.10. About 11 recent downloads | Do not use |
| `corevpn-config` 0.6.0 ([crates.io][corevpn]) | MIT OR Apache-2.0 | Only generates profiles (`ClientConfig::to_ovpn`); it has no parser (`src/client.rs:147-247`) | Not applicable |

The import is about 400–600 lines, or 3–4 days. The risks are:
- silently ignoring a directive that matters for security;
- path resolution and reading key files;
- fuzzing the tokenizer. Add a `cargo fuzz` target next to the existing OpenVPN targets.

## 5. Ranking, effort and lab tests

| Rank | Item | Size | Days | Main risk | Lab variant (extending `m2-fixture.sh` variants, `scripts/interop/m2-fixture.sh:326-339`) |
|---|---|---|---|---|---|
| 1 | Renegotiation | 500–700 LoC | 4–6 | Send-key switch timing; ACKs across `key_id`s | `reneg`: server `reneg-sec 10` + `hand-window 5`. Keep an echo stream for ≥ 100 s, which covers ≥ 8 renegotiations and therefore the 7→1 wrap. Assert that no echo gap exceeds 1 s and that the server log shows `key_id` cycling. Also run `reneg-client`: server `reneg-sec 0`, client `reneg-sec 10`. |
| 2 | auth-user-pass + auth-token | 200–300 | 2–3 | Unsolicited token `PUSH_REPLY`; credential lifetime | `auth`: script above; good and bad password (expect `AUTH_FAILED,bad credentials`); a 128-byte password (expect "too long"). `auth-token`: add `auth-gen-token`, `reneg-sec 60` and `hand-window 25`. Run for ≥ 150 s and assert that `/tmp/auth.log` has exactly one line. |
| 3 | tls-crypt v1 | 250–350 | 2–3 | Replay window and overhead | Offline: the two KATs from §2.5. `tls-crypt` variant: `openvpn --genkey tls-crypt /etc/openvpn/pki/tc.key` ([26] `encryption-options.rst:37-78`) plus `tls-crypt …`. Combine it with `reneg-sec 10` once bit 9 is advertised. |
| 4 | `.ovpn` import | 400–600 | 3–4 | Silent ignores | Unit and fuzz tests. Then generate the lab client profile from the fixture and connect through the importer. |

Total: about 1,350–1,950 lines and 11–16 days. This sits inside the earlier 6–9 week production estimate, which also included TCP, the PRF fallback and other ciphers.

## Limitations

- I read the code and checked two vectors, but ran nothing against a server. The following claims come from reading and are untested:
  - the timing of the send-key switch;
  - the server keeping a lame duck alive when the client ignores a renegotiation;
  - the server refusing to start when the token renewal is below twice `hand-window`.
- The PKCS#11 setting of the Alpine build comes from the APKBUILD, not from running `openvpn --version` in the container.
- I did not check servers other than 2.6 (2.4/2.5, Access Server, SoftEther), or 2.7 behaviour beyond its defaults and triggers.
- Omnitun's renegotiation code was not re-read for this report.

## Unresolved questions

1. Should auth-user-pass take the password only from the profile or a file, or also from an interactive CLI prompt? This decides whether `auth-nocache` is supported or refused. It is a product decision.
2. Should the `.ovpn` importer support multiple `remote` lines with failover now, or refuse more than one?
3. Should a renegotiation failure keep the tunnel up on the lame-duck key while reconnecting in the background, as recommended, or end the tunnel and reconnect, which is simpler and drops traffic for a few seconds?
4. Should tls-auth be added alongside tls-crypt? It costs about 100 more lines and is common in older provider profiles. The ADR lists both.

[o877]: https://github.com/OpenVPN/openvpn/blob/d242e41a1b07c06deba734785453db45fa261df9/src/openvpn/options.c#L877-L881
[o27]: https://github.com/OpenVPN/openvpn/blob/04ff970125a61d5d6c97e7dcab90baf13885c401/src/openvpn/options.c#L881-L884
[init]: https://github.com/OpenVPN/openvpn/blob/d242e41a1b07c06deba734785453db45fa261df9/src/openvpn/init.c#L3278-L3291
[init27]: https://github.com/OpenVPN/openvpn/blob/04ff970125a61d5d6c97e7dcab90baf13885c401/src/openvpn/init.c#L3302-L3309
[rst]: https://github.com/OpenVPN/openvpn/blob/d242e41a1b07c06deba734785453db45fa261df9/doc/man-sections/renegotiation.rst
[trig]: https://github.com/OpenVPN/openvpn/blob/d242e41a1b07c06deba734785453db45fa261df9/src/openvpn/ssl.c#L3127-L3143
[rustls]: https://docs.rs/rustls/latest/rustls/client/struct.ClientConnection.html
[apk]: https://github.com/alpinelinux/aports/blob/3.23-stable/main/openvpn/APKBUILD
[ovpnfile]: https://crates.io/crates/ovpnfile
[corevpn]: https://crates.io/crates/corevpn-config

Base URLs for the other citations: [26] https://github.com/OpenVPN/openvpn/blob/d242e41a1b07c06deba734785453db45fa261df9/ · [27] https://github.com/OpenVPN/openvpn/blob/04ff970125a61d5d6c97e7dcab90baf13885c401/ · [rfc] https://github.com/OpenVPN/openvpn-rfc/blob/a58b36fbfa87e53667929149baf97dfa5d1f1c26/openvpn-wire-protocol.xml · [ov3] https://github.com/OpenVPN/openvpn3/blob/53d0deb8046416178578f0ef9576c97ed1b46d89/openvpn/client/cliopt.hpp. Paths are `src/openvpn/…`, `doc/man-sections/…`, `doc/…` and `tests/unit_tests/openvpn/…`, with `#Lx-Ly` for line ranges.

Status: DONE_WITH_CONCERNS
Summary: Renegotiation, auth-user-pass with auth-token, tls-crypt v1 and `.ovpn` import were mapped to 2.6.23 source and line ranges, with two tls-crypt KATs verified. Three behaviours (the send-key switch timing, server lame-duck survival and the token-renewal start check) come from reading code and need confirming in the Docker lab.
