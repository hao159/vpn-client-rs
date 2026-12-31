# Profiles

A profile is a TOML file `<name>.toml` in a profiles directory. `Profile::load` accepts WireGuard, OpenVPN, IPsec, [SSTP](#sstp) and [L2TP](#l2tp) profiles, each with its feature; see the [library guide](library.md#other-protocols) for Fortinet SSL VPN and CSTP ([`profile.rs`](../../crates/vpn-client/src/profile.rs), [ADR 0005](../adr/0005-profiles-and-credentials.md), [ADR 0011](../adr/0011-production-openvpn-and-ipsec.md)). Secrets are never written inline: keys and passwords live in separate files that the profile references by path. OpenVPN and IPsec are experimental and need the `openvpn` and `ipsec` features, which the `vpn-client` binary enables by default; a profile for a protocol compiled out is refused with ``protocol `openvpn` is not enabled in this build``.

## Where profiles live

| OS | Default profiles directory |
| --- | --- |
| Linux, macOS | `$XDG_CONFIG_HOME/vpn-client/profiles` when `XDG_CONFIG_HOME` is an absolute path, else `$HOME/.config/vpn-client/profiles` |
| Windows | `%APPDATA%\vpn-client\profiles` |

The CLI's global `--profiles-dir <PATH>` and the library's `Profile::load(dir, name)` take any other directory ([`Profile::default_dir`](../../crates/vpn-client/src/profile.rs)).

A profile name is 1 to 64 characters of `A-Z a-z 0-9 _ -`. `vpn-client profiles list` prints the names of the `*.toml` files in the directory, sorted (`cli_profiles_list_sorted` in [`crates/vpn-cli/tests/cli.rs`](../../crates/vpn-cli/tests/cli.rs)).

## Example

```toml
# company.toml
protocol = "wireguard"

[wireguard]
private_key_file = "company.key"     # relative to the profiles directory
addresses = ["10.99.0.2/32"]
dns = ["10.99.0.1"]                  # optional: used only by Session::resolve
mtu = 1420                           # optional

[wireguard.peer]
public_key = "<peer public key, base64>"
preshared_key_file = "company.psk"   # optional
endpoint = "vpn.example.com:51820"
allowed_ips = ["10.99.0.0/24"]
persistent_keepalive = 25            # optional
```

This project does not generate keys. One way is `wg genkey | tee company.key | wg pubkey` from wireguard-tools (then `chmod 600 company.key`); give the public key it prints to the peer's administrator.

## Fields

Unknown fields are refused, so a typo is an error rather than a silently ignored setting. Field rules come from [`profile.rs`](../../crates/vpn-client/src/profile.rs) and `WireGuardConfig::validate` in [`crates/vpn-wireguard/src/config.rs`](../../crates/vpn-wireguard/src/config.rs).

| Field | Required | Meaning |
| --- | --- | --- |
| `protocol` | yes | `"wireguard"` for this table; `"openvpn"`, `"ipsec"`, `"sstp"` and `"l2tp"` are described below. Any other value is `unsupported protocol`. |
| `[wireguard]` | yes | The interface table; missing it is `missing [wireguard] table`. |
| `private_key_file` | yes | Path to a file holding the base64 private key (one 44-character line). |
| `addresses` | yes | Tunnel addresses in CIDR form: at least one, at most one IPv4 and one IPv6 network. |
| `dns` | no | DNS servers inside the tunnel, used only by `Session::resolve` in the library. The CLI does not resolve names: `proxy --remote` takes an IP address. Nothing changes the host's DNS settings. |
| `mtu` | no | Tunnel MTU, 1280 to 1500; default 1420. |
| `[wireguard.peer]` | yes | The one peer. Several peers are not supported ([PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md#feature-matrix-wireguard)). |
| `public_key` | yes | The peer's base64 public key. This is public, so it is inline. |
| `preshared_key_file` | no | Path to a file holding the base64 preshared key. |
| `endpoint` | yes | The peer's UDP address as `host:port`. A host name is resolved by the operating system's resolver, outside the tunnel. |
| `allowed_ips` | yes | Networks routed to the peer and accepted from it; at least one. Traffic to other addresses is not sent; packets from other sources are dropped. |
| `persistent_keepalive` | no | Seconds between keepalives when idle; off when absent. |

## OpenVPN

```toml
# office.toml
protocol = "openvpn"

[openvpn]
remotes = ["vpn1.example.com:1194", "203.0.113.7:1194"]
ca_file = "office-ca.pem"
cert_file = "office.pem"               # optional: omit both for username-only servers
key_file = "office.key"                # secret
verify_x509_name = "vpn.example.com"   # required with user_auth unless insecure_any_server_name = true
tls_crypt_key_file = "office-tc.key"   # secret; or tls_auth_key_file + tls_auth_digest
reneg_sec = 3600                       # optional
mtu = 1400                             # optional
redirect_gateway = false               # optional; true sends all IPv4 through the tunnel
redirect_gateway_ipv6 = false          # optional; the same for IPv6

[openvpn.user_auth]                    # optional
username = "alice"
password_file = "alice.pass"           # secret; omit to be prompted
```

Field rules come from [`profile/openvpn.rs`](../../crates/vpn-client/src/profile/openvpn.rs) and `OpenVpnConfig::validate` in [`crates/vpn-openvpn/src/config.rs`](../../crates/vpn-openvpn/src/config.rs). Unknown fields are refused, including an inline `password`.

| Field | Required | Meaning |
| --- | --- | --- |
| `remotes` | yes | 1 to 8 server endpoints, tried in order: `host:port` for UDP, `tcp://host:port` for TCP (`[v6]:port` for an IPv6 literal). Prefer UDP; TCP is for networks that block it, and is slow on lossy paths. Host names are resolved on each connect attempt by the operating system's resolver. |
| `ca_file` | yes | PEM certificate(s) of the CA that signed the server certificate; the system trust store is never used. May also hold [revocation lists](#certificate-revocation-lists). |
| `cert_file`, `key_file` | together | The PEM client certificate chain and its private key (secret). Omit both for a server with `verify-client-cert none`, which then needs `user_auth`. |
| `verify_x509_name` | with `user_auth` | The common name the server certificate must carry (openvpn `verify-x509-name <name> name`). Without it, any server certificate from the CA is accepted, so a profile that sends a password is refused unless it sets `insecure_any_server_name = true`. |
| `insecure_any_server_name` | no | `true` allows `user_auth` without `verify_x509_name`; default `false`. |
| `tls_crypt_key_file` | no | An "OpenVPN Static key V1" file for tls-crypt (secret). |
| `tls_auth_key_file` | no | A static key file for tls-auth (secret); the client uses key direction 1, so the server must use 0. Not with `tls_crypt_key_file`. |
| `tls_auth_digest` | no | The server's `auth` digest for tls-auth: `SHA1` (default), `SHA256` or `SHA512`. Only with `tls_auth_key_file`. |
| `reneg_sec` | no | Seconds between client-started renegotiations; default 3600, `0` leaves them to the server. |
| `mtu` | no | Tunnel MTU when the server pushes none, 576 to 9000; default 1400. |
| `redirect_gateway` | no | `true` sends every IPv4 destination of the session through the tunnel, also when the server does not push `redirect-gateway`; the server must forward the traffic. Default `false`: only the networks the server pushes. The host's routes never change. |
| `redirect_gateway_ipv6` | no | The same for every IPv6 destination. It needs a server that assigns an IPv6 address; without one the session carries only IPv4 and reports a warning. Default `false`. The IPv6 networks the server pushes need no setting. |
| `allow_legacy` | no | Legacy mechanisms this profile may use: `openvpn-tls12-without-ems`, `openvpn-tls1-prf-data-keys`. See [Legacy compatibility](#legacy-compatibility). |
| `[openvpn.user_auth]` | no | `username` (1 to 127 bytes, no control characters) and `password_file` (secret). Without `password_file`, the password is asked through the prompter on each connect attempt. |

### Importing an `.ovpn` file

`vpn-client profiles import <file.ovpn> --name <name>` writes an OpenVPN profile and its files from a `.ovpn` client configuration ([cli.md](cli.md#profiles-import)). The runtime loads only TOML profiles. A `.ovpn` is treated as untrusted input: every directive is accepted, ignored with a warning, or refused by name ([`profile/ovpn.rs`](../../crates/vpn-client/src/profile/ovpn.rs), following OpenVPN 3's client option policy). The result is checked as `Profile::load` checks a profile, so a written profile loads.

| Directive | Becomes |
| --- | --- |
| `client`, `pull`, `tls-client`, `nobind`, `dev tun` | Accepted; the client is always a tun client. |
| `remote host [port] [udp*\|tcp*]` (1 to 8, in order), `port`, `proto` | `remotes`; a remote without a port takes `port`, default 1194, and one without a transport takes `proto`, default UDP. An IPv6 literal becomes `[v6]:port`. |
| `ca`, `cert`, `key`, `tls-crypt` (inline block or file) | `ca_file`, `cert_file`, `key_file`, `tls_crypt_key_file`, written as `<name>.ca.crt`, `<name>.crt`, `<name>.key`, `<name>.tc.key`. Without `cert` and `key` the profile has no client certificate. |
| `tls-auth` with key direction 1 (on its line or as `key-direction 1`), `auth` | `tls_auth_key_file` (`<name>.ta.key`) and `tls_auth_digest` (SHA1, SHA256 or SHA512). Key direction 0, or none, is refused. Without `tls-auth`, `auth` and `key-direction` are ignored with a warning. |
| `verify-x509-name <name> name` | `verify_x509_name`. |
| `remote-cert-tls server` | Accepted: the client always requires the serverAuth key usage. |
| `cipher`, `data-ciphers` | Accepted when the list includes AES-256-GCM, the only data cipher. |
| `tls-version-min 1.0`/`1.1`/`1.2` [`or-highest`] | Accepted: the client negotiates TLS 1.2 or 1.3. |
| `auth-user-pass [file]` | `[openvpn.user_auth]` with the file's first line as `username` (or `--username`), and no `password_file`. |
| `auth-nocache`, `reneg-sec`, `tun-mtu` | Accepted; `reneg_sec` and `mtu`. |
| `keepalive`, `explicit-exit-notify`, `persist-*`, `resolv-retry`, `verb`, `mute`, `mute-replay-warnings`, `sndbuf`, `rcvbuf`, `allow-compression`, `comp-lzo no`, `compress` [`stub`/`stub-v2`], `setenv` (other than `setenv opt`); scripts and hooks: `script-security`, `up`, `down`, `down-pre`, `up-delay`, `up-restart`, `route-up`, `route-pre-down`, `ipchange`, `plugin` | Ignored with a warning: they have no effect on an in-process client, which runs no scripts. A server that uses compression framing is refused at connect. |
| `proto tcp-server`, `dev tap`, `tls-crypt-v2`, `secret`, `<connection>`, `http-proxy*`, `socks-proxy*`, `pkcs11-*`, `pkcs12`, `cryptoapicert`, `static-challenge`, compression with an algorithm, `verify-x509-name` with the type `subject` (the default) or `name-prefix`, push-only options (`ifconfig`, `route-gateway`, `peer-id`, `auth-token`, ...) | Refused by name. |
| `redirect-gateway` | `redirect_gateway = true`. The flags `def1`, `local`, `autolocal`, `bypass-dhcp`, `bypass-dns` and `block-local` are about a host's routes and change nothing; `ipv6` sets `redirect_gateway_ipv6 = true`; `!ipv4` leaves `redirect_gateway` out; unknown flags are refused. |
| `route`, `route-ipv6`, `dhcp-option`, `pull-filter`, `route-nopull`, `block-outside-dns` | Refused by name, even under `setenv opt` or `ignore-unknown-option`: routes and DNS servers come only from the server's push and the profile, and the client never changes the host's. |
| Anything else | Refused, unless `ignore-unknown-option <directive>` or `setenv opt <directive>` covers it; then ignored with a warning. Neither covers a security setting (`verify-*`, `remote-cert-*`, `tls-*`, `auth-user-pass`, `cipher`, `data-ciphers*`, `ca`, `cert`, `key`, `auth`, `key-direction`, ...), which stays refused. |

Messages name the line and the directive, never a value, and never quote an inline block.

Files named by path are read only from directly beside the `.ovpn`, never from a subdirectory: absolute paths, `..` components, drive, UNC and device paths, hidden components (starting with `.`, such as `.git` or `.ssh`) and components ending in `.` or a space are refused before any read. This keeps a hostile `.ovpn` from presenting a certificate and key found elsewhere under its directory. An `auth-user-pass` file still gives the username from its first line, which the import prints; check it before connecting. A symlink anywhere on the path, and anything but a regular file, is refused: on unix each directory is opened without following links and the file with `O_NOFOLLOW` and `O_NONBLOCK`; on Windows each component is checked and the opened handle must be a regular file, not a reparse point. The import lists each file it reads on stderr.

A password is never copied, so an imported `auth-user-pass` profile prompts for its password. A prompted password is kept in memory only, zeroized when it is dropped, and resent on renegotiations until the server pushes an `auth-token`, which replaces it; `auth-nocache` is therefore accepted. To connect without a prompt, add a `password_file` under `[openvpn.user_auth]` (see [Paths and password files](#paths-and-password-files)). A profile with `auth-user-pass` must also set `verify-x509-name <name> name`; otherwise the import is refused unless `--insecure-any-server-name` is passed, which sets `insecure_any_server_name = true`.

## IPsec

```toml
# gateway.toml
protocol = "ipsec"

[ipsec]
gateway = "vpn.example.com:4500"
gateway_id = "vpn.example.com"
ca_file = "gw-ca.pem"
eap_identity = "alice@example.com"
password_file = "alice.pass"           # secret; omit to be prompted
otp = "append"                         # optional: "none" (default) or "append"
dpd_interval_secs = 30                 # optional
mtu = 1400                             # optional
ipv6 = false                           # optional; ask for IPv6 beside IPv4
```

Field rules come from [`profile/ipsec.rs`](../../crates/vpn-client/src/profile/ipsec.rs) and `IpsecConfig::validate` in [`crates/vpn-ipsec/src/config.rs`](../../crates/vpn-ipsec/src/config.rs).

| Field | Required | Meaning |
| --- | --- | --- |
| `gateway` | yes | The gateway's UDP endpoint as `host:port`, normally port 4500. A host name is resolved on each connect attempt; its first IPv4 address is used, or its first address when it has none. |
| `gateway_id` | yes | The gateway's identity, a DNS name or IP address; it must match the gateway's IDr and, except with `psk_file`, a subjectAltName of its certificate. |
| `ca_file` | without `psk_file` | PEM certificate(s) of the CA that signed the gateway certificate. May also hold [revocation lists](#certificate-revocation-lists). |
| `eap_identity` | without `psk_file` | The EAP identity: `user@domain`, or a user name without a domain, such as a local account of a Windows server (`"alice"`, or `"HOST\\alice"` with the backslash doubled as TOML wants). With `psk_file`: our IKE identity, or absent for our own address. |
| `password_file` | no | The EAP password (secret). Without it, the password is asked through the prompter on each connect attempt, before any one-time code. |
| `otp` | no | `"append"` asks for a one-time code on each attempt and appends it to the password; default `"none"`. |
| `dpd_interval_secs` | no | Seconds without traffic from the gateway before the client checks it is alive, 10 to 3600; default 30. |
| `mtu` | no | Tunnel MTU, 576 to 9000; default 1400. |
| `ipv6` | no | `true` asks the gateway for an IPv6 address and networks beside IPv4. A gateway that gives none leaves the session with IPv4 and a warning. Some gateways refuse the whole tunnel instead; the error then names this setting, and the client does not try again without it. Needs an `mtu` of 1280 or more and excludes `fortigate_compat`. Default `false`. |
| `eap_server_name`, `eap_ca_file`, `cert_file`, `key_file` | together | EAP-TLS instead of a password: the name and single CA certificate of the authentication (RADIUS) server, optionally with [revocation lists](#certificate-revocation-lists), and the client certificate chain and key (secret). |
| `psk_file` | no | A pre-shared key (secret, one line) that authenticates both sides, instead of `ca_file` and EAP. Needs `ike-preshared-key` in `allow_legacy`. |
| `allow_legacy` | no | `ike-rsa-sha1-auth`, `ike-preshared-key`. See [Legacy compatibility](#legacy-compatibility). |
| `fortigate_compat` | no | `true` is shorthand for `ike-rsa-sha1-auth`, which FortiGate gateways with an RSA certificate need ([ADR 0008](../adr/0008-fortinet.md)); default `false`. AES-CBC with HMAC-SHA2 is always offered after AES-GCM. |
| `push_wait_secs` | no | Seconds, 5 to 120, to wait for an out-of-band push approval after the password. |

## SSTP

Experimental; the `vpn-client` CLI has it by default, the library behind the feature
`sstp`. In the library, for a profile called `office.toml`, load
`Profile::load(dir, "office")?.into_connect_config()?` and pass that
configuration to `VpnClient::connect` for one attempt or `connect_rebinding`
for [managed certificate-based recovery](library.md#events-state-and-rebinding).
There is no fallback to a password, and the CLI does not ask for one: MS-CHAPv2 needs a `password_file`. Reload explicitly after changing key files.

```toml
protocol = "sstp"

[sstp]
endpoint = "192.0.2.55:443"
gateway_name = "sstp.example.com"
gateway_ca_file = "https-ca.pem"
eap_identity = "anonymous"
eap_server_name = "auth.example.com"
eap_ca_file = "eap-ca.pem"
cert_file = "client.pem"
key_file = "client.key"
routes = ["10.0.1.0/24"]
```

Every field is required for EAP-TLS. Supply a numeric TCP endpoint (no host DNS lookup),
the HTTPS and EAP certificate names, and exactly one PEM CA certificate for
each trust decision. The anchors may be the same if explicitly configured.
Each file may also hold [revocation lists](#certificate-revocation-lists).
`cert_file` holds the PEM client chain, leaf first. `key_file` holds one
matching unencrypted PEM private key, subject to the [secret file
rules](#file-permission-rules). Never include a key or password in TOML.

Supply 1–64 canonical IPv4 split networks, not a default route. Include the
network of any intended IPCP DNS server. The authenticated [loopback
test](../../crates/vpn-client/tests/sstp/profile.rs) checks this profile
path with distinct temporary CAs. EAP-TLS against Windows Server has not been
tested; [MS-CHAPv2 has](../reports/interop-windows-rras-2026-12.md).

For a server that offers only MS-CHAPv2, such as RouterOS, replace the five
EAP fields with a user name and password and allow the mechanism:

```toml
username = "alice"
password_file = "alice.pass"           # secret
allow_legacy = ["ppp-mschapv2"]
```

The HTTPS certificate is verified as before, and SSTP crypto binding ties the
login to that TLS connection.

## L2TP

Experimental; the CLI has it by default, the library behind the feature `l2tp`.
The PPP password always comes from `ppp_password_file`; only the IKE password may be
[prompted](#paths-and-password-files). IPsec protects L2TP in transport mode, also through address
translation, and PPP authenticates separately inside it.

```toml
protocol = "l2tp"

[l2tp]
gateway = "vpn.example.com:4500"
gateway_id = "vpn.example.com"
ca_file = "gw-ca.pem"
eap_identity = "alice@example.com"
password_file = "alice.pass"           # secret; the IKE password
ppp_identity = "anonymous"
eap_server_name = "auth.example.com"
eap_ca_file = "eap-ca.pem"
cert_file = "client.pem"
key_file = "client.key"                # secret
routes = ["10.0.1.0/24"]
```

A gateway of the kind most routers call "L2TP/IPsec with a pre-shared key"
needs three legacy mechanisms:

```toml
[l2tp]
gateway = "203.0.113.7:4500"
gateway_id = "203.0.113.7"             # what the gateway calls itself
ike_version = 1
psk_file = "ike.psk"                   # secret
ppp_username = "alice"
ppp_password_file = "alice.pass"       # secret
allow_legacy = ["ikev1", "ike-preshared-key", "ppp-mschapv2"]
routes = ["10.0.1.0/24"]
```

| Field | Meaning |
| --- | --- |
| `gateway`, `gateway_id`, `ca_file`, `eap_identity`, `password_file`, `psk_file`, `dpd_interval_secs` | As in `[ipsec]`. A gateway behind a translator may identify itself by its private address; the error names the identity it sent. |
| `ike_version` | `2` (default) or `1`. IKEv1 is main mode with `psk_file`, and the gateway must accept it on UDP port 4500 from the first message. |
| `ppp_identity`, `eap_server_name`, `eap_ca_file`, `cert_file`, `key_file` | PPP EAP-TLS, as in `[sstp]`. |
| `ppp_username`, `ppp_password_file` | PPP MS-CHAPv2 instead. |
| `routes` | 1 to 64 IPv4 split networks, as in `[sstp]`. |
| `local_port` | Our L2TP port, default 1701, which some servers insist on. Give each client a different one when several share a public address: a gateway such as RouterOS otherwise cannot tell them apart and may send one client's traffic to another. |
| `allow_legacy` | `ike-rsa-sha1-auth`, `ike-preshared-key`, `ikev1`, `ppp-mschapv2`. |

## Certificate revocation lists

Every CA file of a profile (`ca_file`, `gateway_ca_file`, `eap_ca_file`) may hold certificate revocation lists (CRLs) beside the CA certificate, as PEM blocks:

```sh
cat office-ca.crt office-ca.crl > office-ca.pem
```

With at least one `-----BEGIN X509 CRL-----` block, revocation is enforced for the servers that this file verifies. A server is refused if the CA revoked its certificate, if a list is past its `nextUpdate`, or if a certificate of its chain is covered by no list. A chain with an intermediate CA needs a list of the root and one of the intermediate. A list that cannot be read is an error. Without any list, revocation is not checked.

- The client never downloads a list, because the request would leave outside the tunnel. Replace the file before the `nextUpdate` of its list, then disconnect and connect again: a running session and its reconnects keep the lists they started with.
- The list must be PEM and version 2 with a `nextUpdate`. Convert a DER list with `openssl crl -inform DER`. `openssl ca -gencrl` writes version 1 if its configuration sets neither `crlnumber` nor `crl_extensions`.
- The CA file may hold at most 64 KiB, about a thousand revoked certificates.

A CA certificate that has expired or is not valid yet is refused, with or without a list. `ca_file` may hold the old and the new CA certificate during a change. The reasons are in [ADR 0014](../adr/0014-certificate-revocation-by-supplied-crls.md).

## Legacy compatibility

Every profile is strict by default. `allow_legacy` names the mechanisms with a
known weakness that this one connection may use; it changes no other
connection. The client never falls back to a mechanism on its own: without the
name, a server that needs it is refused, and the error names the setting. When
a mechanism is used, the session reports a
[`SecurityWarning`](library.md#legacy-mechanisms).

| Name | Allow it when | What you give up |
| --- | --- | --- |
| `openvpn-tls12-without-ems` | The server speaks TLS 1.2 without the Extended Master Secret | Protection against a malicious server that relays the session |
| `openvpn-tls1-prf-data-keys` | The server does not support TLS-EKM data keys | Data keys then come from an old MD5 and SHA-1 construction |
| `ike-rsa-sha1-auth` | The gateway signs with RSA and SHA-1 | A signature an attacker with large resources may forge |
| `ike-preshared-key` | The gateway has no certificate | Anyone who knows the key can pose as the gateway; a weak key can be guessed offline |
| `ikev1` | The gateway's L2TP server has no IKEv2 | A maintained protocol |
| `ppp-mschapv2` | The server has no EAP | Only the tunnel around it protects the password |

For OpenVPN on RouterOS, also set `mtu` at least 52 bytes below the smallest MTU on the
path: RouterOS drops the session without a word when one of its own packets is too
large ([report](../reports/interop-routeros-2026-12.md#udp-at-the-tunnel-mtu)).

RouterOS 7 needs both OpenVPN names, `ppp-mschapv2` for SSTP and L2TP, and
`ikev1` with `ike-preshared-key` for its automatic L2TP/IPsec setup. Its IKEv2
server needs none with EAP. An IKE pre-shared key should be long and random, and
one per user: everyone who knows it can pose as the gateway, and with L2TP also
collect the MS-CHAPv2 exchange inside. `ike-rsa-sha1-auth` and `fortigate_compat`
concern a gateway certificate and are refused together with `psk_file`.

Nothing turns off certificate or identity checks. MS-CHAPv1, PPTP, DES, 3DES
and RC4 are not implemented ([ADR 0013](../adr/0013-secure-by-default-compatibility-by-opt-in.md)).

## Reconnecting to another address

By default a session ends when a reconnect gets another address, route, DNS server
or MTU. For a server that leases addresses from a pool, accept the change with a key
beside `protocol`, above the protocol's table:

```toml
protocol = "l2tp"
accept_new_address = true
```

It applies to OpenVPN, IPsec, SSTP and L2TP profiles; a WireGuard profile states its
own addresses and refuses the key. What the application sees is in the
[library guide](library.md#a-new-address-after-a-reconnect).

## Reconnecting

Any profile may say what happens after an established tunnel is lost. Without this table the CLI reconnects with three attempts for each loss, and the library does what the application chose.

```toml
[reconnect]
max_attempts = 10          # failed attempts in a row before giving up
initial_backoff_secs = 1   # delay after the first failure; doubles
max_backoff_secs = 30
jitter_percent = 50        # up to this share is taken off each delay at random
timeout_secs = 300         # limit for one recovery; 0 for none
after_server_close = false # also return after the server ended the tunnel in order
```

The values shown are the defaults. `enabled = false` turns reconnecting off. The table goes after the protocol's tables or before them, not inside.

A wrong password, a certificate that fails its checks or a refusal by a security policy always ends the session. `after_server_close` helps with an SSTP server that restarts, but the client then also returns after an administrator disconnected it, as long as its login is still accepted.

## Paths and password files

A password file holds one line: a trailing newline (`\n` or `\r\n`) is dropped. An empty file, a NUL byte, a second line, text that is not UTF-8, and a password over 127 bytes (OpenVPN) or 255 bytes (IPsec) are refused.

An OpenVPN username/password or IPsec profile without a password file, or with `otp = "append"`, needs a prompt on every connect attempt. In the library the prompt goes through the `ConnectOptions` prompter ([library.md](library.md)); without one, `connect` refuses the configuration before any attempt (`this profile needs interactive authentication: set SessionOptions::prompter`). The `vpn-client` CLI asks on the terminal of the `connect` or `proxy` command, without echo, and fails without a terminal with `error: profile needs a password; run in a terminal or add password_file`. The daemon keeps a password it was given for the session's reconnects; a one-time code cannot be reused, so a reconnect that needs one ends the session with `reauthentication needed` ([cli.md](cli.md#prompts)). For unattended use, give the profile a `password_file` and no one-time code.

Relative paths resolve against the profiles directory, not the working directory. Absolute paths are used as written.

Every `password_file`, `psk_file` and `ppp_password_file` must lie inside the profiles directory: a relative path, or an absolute one below the directory, without `..`. Otherwise a profile from someone else could name any file of yours and have its content sent to its own server. To use a file elsewhere, move it, or pass `--allow-outside-secrets` to `connect` or `proxy` (in the library, `Profile::allow_outside_secrets(true)`) for a profile you trust. Certificates and private keys may lie elsewhere. Read a profile you did not write before you install it: it can still name the password file of another profile.

On Windows, a path must be a drive path (`C:\...`) or relative: network (`\\server\share`), device, `\\?\` and `\??\` paths are refused before any file is opened, because a profile written by someone else must not make the client send your credentials to a share or a pipe.

## File permission rules

The client checks every file it reads before it trusts it ([SECURITY_MODEL](../SECURITY_MODEL.md), "Key file tampering or disclosure"). Every OS: files over their limit are refused before parsing (a profile or a certificate file 64 KiB, a WireGuard key file 127 bytes, a private key file 16 KiB, a static key file 4 KiB, a password file the password's limit plus a line ending), and secret files (keys, static keys, passwords) must be regular files, not symlinks. Certificate files follow the profile-file rules.

### Linux and macOS

| Object | Rule | Fix |
| --- | --- | --- |
| Profiles directory | Owned by you or root; not writable by group or others | `chmod go-w <dir>` |
| Profile file | A regular file owned by you or root; not writable by group or others | `chmod go-w <file>` |
| Certificate files (`ca_file`, `cert_file`) | A regular file owned by you or root; not writable by group or others | `chmod go-w <file>` |
| Secret files (key, preshared key, static key and password files) | Owned by you or root; no group or other permission bits (mode 0600) | `chmod 600 <file>` |

Tests: `profile_rejects_world_readable_key`, `profile_rejects_world_readable_psk`, `profile_rejects_symlinked_key`, `profile_rejects_fifo_key`, `profile_rejects_group_writable_dir`, `profile_rejects_oversized_profile` and `profile_rejects_oversized_key_file` in [`crates/vpn-client/tests/profile.rs`](../../crates/vpn-client/tests/profile.rs).

### Windows

Each object is opened without following reparse points and checked through that handle ([`acl.rs`](../../crates/vpn-client/src/profile/acl.rs), [`windows_acl.rs`](../../crates/vpn-client/src/profile/windows_acl.rs)):

- the owner must be you, SYSTEM or Administrators, and a NULL DACL is refused;
- key files: no other principal may hold any right beyond reading attributes and the ACL;
- the profile file and directory: others may read and list them, but not write, add or delete entries, delete, or change the ACL or owner;
- symlinks, junctions and other reparse points are refused (cloud-synced, compressed and deduplicated files are reparse points too, so keep profiles out of OneDrive folders);
- a key file that another process holds open for writing is refused.

These checks run in CI on `windows-latest` (the `windows_*` tests listed in SECURITY_MODEL).

## What a refusal means

A refusal names the file and the fix, and never prints file contents. The CLI prints it as `error: profile error: ...` and exits with status 2. Messages seen on Linux:

```text
$ vpn-client connect --profile corp
error: profile error: /home/me/.config/vpn-client/profiles/corp.toml must not be writable by group/others (chmod go-w)
$ vpn-client connect --profile corp
error: profile error: key file /home/me/.config/vpn-client/profiles/corp.key must not be readable by group/others (chmod 600)
$ vpn-client connect --profile corp
error: profile error: /home/me/.config/vpn-client/profiles must not be writable by group/others (chmod go-w)
$ vpn-client connect --profile 'bad name'
error: invalid value 'bad name' for '--profile <NAME>': invalid profile name "bad name" (allowed: 1-64 of A-Z a-z 0-9 _ -)
```

| Message contains | Meaning |
| --- | --- |
| `must not be writable by group/others` | The profile file or directory mode is too open. |
| `must not be readable by group/others` | A key file is not mode 0600. |
| `must be owned by you or root` | Another user owns the file; they could replace it. |
| `must not be a symlink` / `must be a regular file` | Point the profile at the real file. |
| `must name a file inside the profiles directory` | A password file lies elsewhere; see [Paths and password files](#paths-and-password-files). |
| `is not a valid base64 32-byte key` | The key file does not hold one WireGuard key. |
| `password file ... holds more than N bytes` / `is empty` / `must hold one line` | The password file breaks the one-line rule above. |
| `user_auth sends a password: set verify_x509_name ...` | An OpenVPN profile with `user_auth` names no server; set `verify_x509_name`. |
| ``protocol `X` is not enabled in this build`` | The binary or library was built without that protocol's feature. |
| `parse error at byte A..B` | The TOML does not parse or has an unknown field; the bytes locate it. |
| `invalid profile <name>: invalid configuration: ...` (for example `mtu 9000 outside 1280..=1500`) | A field breaks a rule in the table above. |
| Windows: `only you, SYSTEM and Administrators may access it (cmd.exe: icacls ...)` | The DACL grants someone else; the message gives the `icacls` command that fixes it. |

A profile name with no file (`nosuch.toml: No such file or directory`) is an I/O error and exits with status 1.

---

Checked on Linux at commit `ff62b37` with `vpn-client` built from source: the refusals above were produced by changing the modes and fields of a test profile (paths shortened to `/home/me`). The `wg` command was not run.
