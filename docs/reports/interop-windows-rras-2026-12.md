# Interop: RRAS on Windows Server 2022 (2026-12-28)

SSTP, IKEv2 and L2TP/IPsec carry traffic with the Routing and Remote Access Service (RRAS)
of Windows Server 2022. SSTP works with the server's default settings. IKEv2 and L2TP do
not: their default policy is too weak for this library, so an administrator has to
[set a stronger one](#settings-the-server-needs). PPTP was not tested, because the library
does not support it and its encryption is broken.

The run found three defects in the library, all fixed. The client ran on Linux; a client
on Windows has [its own report](interop-windows-client-2026-12.md).

## Compatibility matrix

A row passes only when TCP, UDP, HTTP and DNS crossed the tunnel to a host that is reachable
no other way, and the tunnel gave no way to the server's management network. No certificate,
host name or identity check was turned off in any run.

| Protocol | Login | Server proves itself with | Server policy | Opt-ins | Library |
| --- | --- | --- | --- | --- | --- |
| SSTP, TCP 443 | MS-CHAPv2 | certificate | default | `ppp-mschapv2` | **PASS** |
| IKEv2, ESP in UDP | EAP-MSCHAPv2 | certificate | strengthened | none | **PASS** |
| IKEv2, ESP in UDP | EAP-MSCHAPv2 | certificate | default | | **REFUSED** by both sides: no common proposal |
| L2TP over IKEv1 | MS-CHAPv2 | pre-shared key | strengthened | `ikev1`, `ike-preshared-key`, `ppp-mschapv2` | **PASS** |
| L2TP over IKEv1 | MS-CHAPv2 | pre-shared key | default | the same | **REFUSED** by both sides: no common proposal |

Not run: EAP-TLS, a RADIUS server, domain accounts, L2TP with a certificate, IPv6, a path
with loss, many sessions at once, a long soak, and other Windows versions.

### Behaviour

| Test | SSTP | IKEv2 | L2TP |
| --- | --- | --- | --- |
| Wrong password refused | pass | pass | pass |
| Unknown CA, wrong server name refused | pass | pass | no certificate |
| Wrong pre-shared key refused | none | none | pass |
| Traffic after RRAS restarts | pass, with `after_server_close` | pass, with a recovery policy | pass, with a recovery policy |
| Rekey started by the server, under traffic | none | pass | not run |

For the rekey test the key lifetimes were set to 300 s. In 14 minutes RRAS replaced the ESP
keys three times and the IKE keys twice, and none of 828 requests, one a second, failed.

### Through the CLI

`vpn-client connect`, `proxy`, `status --json` and `disconnect` ran on Linux with the
SSTP and L2TP profiles of this server and of RouterOS 7.24.8 (L2TP over IKEv1 and IKEv2).
Each fetched the target's page through the proxy; from this server also a 64 MB file over
each protocol. A wrong password, an untrusted CA, another host name and a wrong pre-shared
key each failed the connect with the reason.

## Settings the server needs

```powershell
$strong = @{ CustomPolicy = $true; EncryptionMethod = 'AES256'; IntegrityCheckMethod = 'SHA256'
    DHGroup = 'ECP256'; CipherTransformConstants = 'GCMAES256'
    AuthenticationTransformConstants = 'GCMAES256'; PfsGroup = 'None' }
Set-VpnServerConfiguration -TunnelType IKEv2 @strong
Set-VpnServerConfiguration -TunnelType L2TP @strong
Restart-Service RemoteAccess
```

Without it L2TP fails with `gateway refused main mode: NO-PROPOSAL-CHOSEN`. IKEv2 fails with
`ikev2 handshake timed out`, and only the debug log says `NO_PROPOSAL_CHOSEN`: that answer is
not authenticated, so the client keeps trying until its time is up. The library does not offer SHA-1 or the 1024 bit group to make this work.
Check that other clients of the server support the stronger policy before changing it.

RRAS uses either a certificate or a pre-shared key for IPsec. With the key, IKEv2 clients
that expect a certificate fail; with the certificate, L2TP clients that use a key fail.

## Defects found in the library, all fixed

1. **IKEv2 refused a login name without a domain.** `eap_identity` had to look like
   `user@domain`, which a local Windows account does not. `alice` and `HOST\alice` now work.
2. **SSTP reported an orderly close as a protocol violation.** Windows ends PPP first, with
   an LCP Terminate-Request. The client now acknowledges it and reports
   `VpnError::ServerClosed`, which `after_server_close` lets a session recover from.
3. **SSTP gave up when the server was still starting.** Windows answers HTTP 401 for a
   moment after a restart. SSTP sends no login over HTTP, so this now counts as passing,
   like 502 to 504. A refused PPP login still ends the session.

## Server behaviour worth knowing

- After a restart the service reports that it runs before it can serve clients. Connections
  failed for up to about 20 s more, and IKE once stayed silent for longer than 45 s, which
  is more than the default attempts of `connect_rebinding` cover. Use
  `connect_with_recovery` when a session has to outlive a server restart.
- In one of eleven restarts with an SSTP session open, the SSTP service of Windows crashed
  while it stopped (`SstpSvc`, exception 0xc0000008) and RRAS stayed down until it was
  started by hand. That test failed for this reason; the ten others came back after about 7 s.
- RRAS opens CCP beside IPCP. The client declines it, as it should.
- The Windows firewall blocks L2TP inside IPsec until a rule allows UDP 1701. The lab's rule
  accepts only packets that IPsec protected, so L2TP is never open in the clear.

## Reproduce

The lab is operator-provided and private. The server needs Windows Server 2022 with the
RemoteAccess role, OpenSSH with a key, and a second NIC on the private LAN of the
[Debian lab](../guide/debian-interop-lab.md), whose target it uses. An OpenSSH config file
(default `~/.ssh/config.vpnrs-windows`) defines the hosts `vpn-windows` and `lab-target`.

```sh
export VPNRS_WINDOWS_CLIENT_NETS=192.0.2.0/24   # the networks that may connect
cd scripts/interop/windows-rras
./lab.sh keys && ./lab.sh provision && ./lab.sh profiles

export VPNRS_WINDOWS_PROFILES=~/vpnrs-lab/profiles-windows
export VPNRS_WINDOWS_SSH_CONFIG=~/.ssh/config.vpnrs-windows
cargo test -p vpn-client-rs --all-features --test windows_lab -- \
    --ignored --test-threads=1 sstp:: ikev2::
```

`./lab.sh provision PreSharedKey` prepares the server for the `l2tp::` tests instead. The
scripts hold no passwords or keys; `lab.sh` creates them in `$VPNRS_LAB_DIR`. They open the
VPN ports to the named client networks only. Do not open this server to the Internet.
