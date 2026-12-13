# SSTP loopback interop with a Go test peer

This is a **scripted** single-session peer, not a production server. It uses
Go's standard-library TLS 1.3, X.509 and exporter instead of rustls or any
client code. Both sides run as non-root, no TUN, routing, packet capture or
real gateway. The harness has no endpoint or credential arguments.

## Reproduce

On Linux, use the pinned Rust toolchain, Go 1.22+ and Python 3. Run from the
repository root. The Go fixture has no external dependencies. Cargo dependencies
must have been fetched before starting the script.

```sh
cargo fetch --locked
bash scripts/interop/sstp/run.sh smoke
bash scripts/interop/sstp/run.sh soak
# Optional: local Docker Engine; same soak, fresh networkless container.
bash scripts/interop/sstp/run.sh isolated
```

`smoke` and `soak` use only a randomly chosen IPv4 loopback listener.
`isolated` builds a pinned Debian image with just the two executables, then
disables external networking and drops all capabilities before any test key
exists. The container runs with a read-only root, ephemeral private files
and no host mount. The [dedicated workflow](../../../.github/workflows/sstp-peer-lab.yml)
runs this final mode on a hosted Linux runner. No secrets or artifacts.

## Pass conditions

1. Load a fresh certificate-only profile through the public Rust client.
   The HTTPS and EAP issuers and expected server identities differ. The
   Go authenticator requires a verified `client.test` certificate, protected
   success, and the exact response on every duplicate EAP Request, including
   TLS fragments and the protected-success ACK. Identifiers wrap past 255.
2. Verify the entire SHA-256 Call Connected using Go's TLS exporter, a
   fresh nonce and the actual HTTPS leaf digest. Check IPCP/DNS assignment
   and decline parallel CCP and IPv6CP with independent LCP rejects.
3. Confirm no out-of-route packet reaches this peer. Exchange two fresh
   512-byte UDP payloads via the in-process network stack. The script
   reflects only the expected IPv4/UDP tuple, not arbitrary IP traffic.
   Require a server-initiated probe and response. In both soak modes
   also require the client's idle probe after about 60 real seconds,
   reply and verify a subsequent datagram.
4. Observe the client's Call Disconnect, final disconnected state,
   empty session registry and exactly one successful Rust test. Absent
   peer, timeout, skipped or filtered test, unexpected frame or payload
   mismatch fails the job.

Not verified here: production SSTP servers, Windows RRAS/NPS, tunnel IPv6,
reconnect, external routing, an idle timeout without a reply or a complete
host leak audit. TCP and DNS queries use the separate
[Rust peer tests](../../../crates/vpn-client/tests/sstp.rs).
