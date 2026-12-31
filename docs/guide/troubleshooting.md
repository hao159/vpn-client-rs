# Troubleshooting

Start with logs: see [Collecting logs](#collecting-logs) at the end. Exit codes are listed in [cli.md](cli.md#exit-codes).

## Handshake timeout

```text
$ vpn-client connect --profile corp
error: connect timed out after 15s
```

The peer never answered the WireGuard handshake. The client makes three attempts of 15 seconds with backoff between them, so the error comes after about 46 seconds (library defaults: [library.md](library.md#timeouts-retries-and-cancellation)). WireGuard peers stay silent to anything they cannot authenticate, so a wrong key looks the same as an unreachable host. Check, in order:

1. `endpoint` in the profile: host and UDP port of the peer. A host name is resolved by the system resolver.
2. A firewall or network that drops outbound UDP to that port.
3. Keys: the peer must list the public key of your `private_key_file`, and your `public_key` must be the peer's. A preshared key must match on both sides.
4. With `-vv` on the command that starts the daemon, `daemon.log` shows `Sending handshake_initiation` lines and, on success, `Received handshake_response`.

With an IKEv2 or L2TP gateway, an error or debug log that ends in `NO_PROPOSAL_CHOSEN` means that the gateway only offers algorithms the client refuses. RRAS on Windows Server does so by default: [settings it needs](../reports/interop-windows-rras-2026-12.md#settings-the-server-needs).

ICMP errors (port or host unreachable) do not end an attempt early: they are counted as transient ([ARCHITECTURE](../ARCHITECTURE.md#concurrency-and-backpressure)).

## Password prompts

```text
$ vpn-client connect --profile office < /dev/null
error: profile needs a password; run in a terminal or add password_file
```

The profile has no `password_file` (or uses a one-time code), and the command had no terminal to ask on. Run it in a terminal, or add a `password_file` ([profiles.md](profiles.md#paths-and-password-files)); a one-time code always needs a terminal. A prompt left unanswered for 300 seconds fails that attempt, and the next attempt asks again ([cli.md](cli.md#prompts)).

`the prompt is no longer wanted; press Enter` means the attempt that asked has ended (its deadline passed, or it failed) while the prompt was open. What you type is not sent; press Enter, and the next prompt, if any, appears.

Two commands that prompt at once in the same terminal (for example `connect` of two profiles started in the background with `&`) both read from it, and each keystroke goes to whichever read gets it: neither answer is reliable. Run prompting commands one at a time per terminal, or answer each in its own terminal.

A session listed as `failed` with `reauthentication needed: run vpn-client connect --profile <name>` lost its tunnel and needed a fresh one-time code to reconnect, which no command was there to give. Run the command it names.

## Another control protocol version

```text
$ vpn-client status
error: the running daemon speaks control protocol 1 and this vpn-client speaks 2: stop it with `vpn-client disconnect --all --stop`, then retry
```

A daemon from before an upgrade is still running. `vpn-client disconnect --all --stop` stops it, ending its sessions; the next `connect` starts the new one. A daemon newer than the command (`use the vpn-client binary that started the daemon`) must be stopped with its own binary.

## Permission refusals

`error: profile error: ... (chmod go-w)` or `(chmod 600)` is a file-permission check, exit 2. The message names the file and the fix; [profiles.md](profiles.md#what-a-refusal-means) lists every rule and message. On Windows the message ends with the `icacls` command to run in `cmd.exe`.

The runtime directory has its own, stricter rule:

```text
$ vpn-client status
error: runtime directory /run/user/1000/vpn-client must not be accessible by group/others (mode 755; chmod 700)
```

Run the `chmod` it names. The directory must be yours and private because the daemon's socket and secret live in it ([cli.md](cli.md#runtime-directory-and-log-file)).

## DNS through the tunnel

The CLI does not resolve names: `proxy --remote` needs an IP address. In the library, `Session::resolve` uses only the session's DNS servers:

- `DnsError::NoServers`: the profile has no `dns` entry, or none of its servers is a routable unicast address of a family the tunnel has (an IPv6 server needs an IPv6 tunnel address). Add a server inside the tunnel, and make sure `allowed_ips` covers it.
- `DnsError::Timeout`: no server answered. Each exchange waits at most 1 second and a silent server is retried up to 3 times per family, so a lookup against a dead server fails in about 3 seconds, and every lookup ends within 5 seconds. Check that the server is reachable through the tunnel (its address in `allowed_ips`, the peer forwarding to it).
- `DnsError::NotFound` / `NoRecords`: the server answered that the name does not exist, or has no A or AAAA record. Names are absolute; search domains are not appended, so use the full name.

Host DNS is never used or changed, so `/etc/resolv.conf` and the system resolver are not involved.

## No IPv6 inside the tunnel

- OpenVPN: the session carries IPv6 only when the server assigns an address (`server-ipv6` or `ifconfig-ipv6-push` there). No setting on the client asks for one.
- IKEv2: set `ipv6 = true`. A warning that the tunnel carries only IPv4 means that the gateway has no IPv6 pool or no IPv6 network for this login. `TS_UNACCEPTABLE` with this setting usually means that the gateway refuses a request for both families: remove it.
- Both need a tunnel MTU of 1280 or more.
- L2TP and SSTP carry only IPv4.

## MTU

Symptoms of an MTU too large for the path: the handshake and small requests work, but large transfers stall. The default tunnel MTU is 1420; the profile's `mtu` accepts 1280 to 1500. Lower it, for example `mtu = 1280`, when the path to the peer has a smaller MTU (PPPoE, mobile networks, another VPN underneath). The userspace stack does no path-MTU discovery ([ARCHITECTURE](../ARCHITECTURE.md#known-limitations)). UDP datagrams larger than the tunnel MTU allows are refused with an error, not fragmented. Bulk transfers were verified live at MTU 1420 and 1280 ([PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md#feature-matrix-wireguard)).

To pick a value, find the path MTU to the peer's endpoint and subtract WireGuard's overhead: 60 bytes when the endpoint is an IPv4 address, 80 when it is IPv6. On Linux, `ping -M do -s <size> <endpoint-ip>` sends unfragmentable packets; the largest `<size>` that gets a reply plus 28 (IPv4) is the path MTU. For example, a path MTU of 1420 gives `mtu = 1360`. Throughput that is far lower than expected while the tunnel otherwise works is also a sign: when the outer datagrams exceed the path MTU, some peers (wireguard-go among them) fragment every full-size packet, and on a lossy path the fragments are lost much more often than whole packets ([interop report](../reports/interop-wireguard-m6-2026-12.md#observations)).

## "Daemon not running"

`status` and `disconnect` do not start the daemon: with no daemon they report `no sessions`, or `error: not connected: <name>` for `disconnect --profile`. Sessions live only as long as the daemon, so after a reboot, `disconnect --all --stop`, the 60-second idle exit, or a crash, connect again.

If `connect` or `proxy` print `the daemon did not start within 5 s; see <runtime dir>/daemon.log`, the daemon failed before it could listen. Read the last lines of `daemon.log`; the runtime-directory rule above is a common cause.

### Socket path too long

Unix socket paths are short (108 bytes on Linux, 104 on macOS). The client and the daemon refuse a `control.sock` path over 103 bytes, which a long `VPNRS_RUNTIME_DIR` (or a long `TMPDIR` on macOS) can reach. The daemon then does not start, and `daemon.log` records `cannot listen on ...`:

```text
$ vpn-client connect --profile corp
error: <runtime dir>/control.sock: socket path <runtime dir>/control.sock is longer than 103 bytes; use a shorter runtime directory
```

Unset `VPNRS_RUNTIME_DIR` or point it at a shorter path. Windows uses a named pipe and has no such limit.

## A stale socket

A daemon that was killed (`kill -9`, a crash, a power loss) leaves `control.sock`, `daemon.pid` and `daemon.secret` behind. You do not need to remove them: a client that finds the socket refusing connections treats the daemon as not running, `connect` starts a new daemon, and only the process that holds the `daemon.lock` lock replaces the old socket and secret. Checked by killing a daemon with SIGKILL, then running `status` (`no sessions`) and `connect` (a new session).

If you delete files by hand, stop any daemon first (`vpn-client disconnect --all --stop`); deleting the runtime directory makes a running daemon exit.

## Failed daemon identity check

```text
$ vpn-client status
error: the process behind /run/user/1000/vpn-client/control.sock failed the daemon identity check; another process may be holding it
```

Before sending a request, the client asks whoever listens on the control socket (or named pipe on Windows) to prove that it knows the secret in `daemon.secret`. This error means the listener could not: another process of yours is holding the endpoint, or `daemon.secret` was replaced while the daemon ran. Within 5 seconds of starting a daemon the client retries, because a new daemon may still be writing its secret.

What to do:

1. Find the process: on Linux `ss -xlp | grep control.sock`, or the pid in `daemon.pid`. On Windows the message names the pipe.
2. Stop it if it is a `vpn-client daemon` you started; `connect` will start a new one. Treat any other process as suspicious: on Windows a process that squats the pipe name could otherwise receive proxied traffic, which is what the check prevents ([ADR 0010](../adr/0010-cli-control-daemon.md#daemon-authentication)).
3. Meanwhile, `proxy --foreground` runs without the daemon; the attached `proxy` says so:

   ```text
   error: the process behind ... failed the daemon identity check; another process may be holding it; `proxy --foreground` runs without the daemon
   ```

## Collecting logs

Logs never contain private keys, preshared keys, the daemon secret or profile contents ([`log.rs`](../../crates/vpn-cli/src/daemon/log.rs), `errors_never_contain_key_material` in [`profile.rs` tests](../../crates/vpn-client/tests/profile.rs)). They do contain profile names, file paths, peer endpoints, tunnel addresses and session ids; review them before you share them.

- **The command:** `-v` (info) or `-vv` (debug) logs to stderr; `RUST_LOG` adds filters, for example `RUST_LOG=vpn_wireguard=trace`.

  ```sh
  vpn-client -vv connect --profile corp 2> vpn-client.log
  ```

- **The daemon** logs to `daemon.log` in the runtime directory (rotated once to `daemon.log.1` at 1 MiB). Its level is the `-v` count of the command that started it, so to debug a daemon, stop it and start it again with `-vv`:

  ```sh
  vpn-client disconnect --all --stop
  vpn-client -vv connect --profile corp
  tail -n 50 "$XDG_RUNTIME_DIR/vpn-client/daemon.log"
  ```

  That is the Linux path when `XDG_RUNTIME_DIR` is set; otherwise the directory is `/tmp/vpn-client-<uid>`. See [cli.md](cli.md#runtime-directory-and-log-file) for other OSes.

- **`proxy --foreground`** runs without the daemon, so its `-vv` output on stderr holds everything.

---

Checked on Linux at commit `ff62b37` with `vpn-client` built from source, against the in-process loopback WireGuard test peer: the handshake timeout (a profile pointing at a closed local port, 46.7 s), the runtime-directory refusal, a 116-byte socket path, the stale socket after SIGKILL, the identity failure (by replacing `daemon.secret` while the daemon ran) and the `-vv` daemon log. The `ss` line was run against that daemon; paths are shortened.
