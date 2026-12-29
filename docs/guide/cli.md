# Command-line client

The `vpn-client` binary (package `vpn-cli`) connects WireGuard, OpenVPN, IPsec, SSTP and L2TP/IPsec [profiles](profiles.md) and relays loopback TCP connections into a tunnel. Like the library it changes no interface, route or DNS setting on the host: only programs that connect to a `proxy` listener use the tunnel. Build it as in [install.md](install.md).

Its subcommands, flags, exit codes and the `status --json` schema carry the 0.x stability promise; human-readable output carries none ([ADR 0009](../adr/0009-versioning-and-releases.md#stability-promise), [ADR 0010](../adr/0010-cli-control-daemon.md#cli-contract)).

## Quick tour

```sh
vpn-client profiles import office.ovpn --name office   # OpenVPN: convert once
vpn-client profiles list
vpn-client connect --profile corp
vpn-client status
vpn-client proxy --profile corp --listen 127.0.0.1:8080 --remote 10.99.0.1:80   # until Ctrl-C
vpn-client disconnect --all --stop
```

## How it works: the daemon

`connect`, `status`, `disconnect` and `proxy` are clients of a per-user daemon that holds every session ([ADR 0010](../adr/0010-cli-control-daemon.md), [`crates/vpn-cli/src/daemon/mod.rs`](../../crates/vpn-cli/src/daemon/mod.rs)).

- **Start.** `connect` and `proxy` start the daemon (`vpn-client daemon`, a hidden subcommand) when none answers. `status` and `disconnect` never start it (`status_and_disconnect_never_start_a_daemon` in [`cli_daemon.rs`](../../crates/vpn-cli/tests/cli_daemon.rs)). The `-v` count of the command that starts the daemon sets the level of its log file. The daemon does not keep the starting command's stdout or stderr open (on Windows the CLI clears the inherit flag on its standard handles first), so a script that reads `connect`'s output to the end does not wait for the daemon.
- **Exit.** The daemon exits 60 seconds after its last session ends with no proxy attached, on `disconnect --all --stop`, on SIGTERM or Ctrl-C (after disconnecting every session), and when its runtime directory or socket disappears.
- **Trust.** Only your OS user can use the daemon: the runtime directory must be private (below), the control channel admits only your user (a peer-uid check on unix, the pipe's DACL on Windows), and before every request the client checks that the daemon knows the secret in `daemon.secret` (an HMAC challenge). No key material crosses the control channel; the daemon reads key files itself with the checks in [profiles.md](profiles.md#file-permission-rules). The only secret on the channel is the answer to a password or one-time-code prompt ([Prompts](#prompts)).
- **One session per profile.** A session is keyed by (profiles directory, profile name). Connecting a profile that is up returns the same session. The same name from another profiles directory is refused (`profile corp is already connected from <dir>`). A lock on the profile name means a profile never runs in the daemon and in a `proxy --foreground` at once, whichever directory each loads it from (`` profile corp is already in use by the daemon or another `proxy --foreground` ``; `one_profile_never_runs_in_the_daemon_and_a_foreground_proxy_at_once`). The lock is per profile, not per key: two profiles that point at the same key file can run at once, and WireGuard peers then see one key from two endpoints, so give each profile its own key.

- **Files elsewhere.** `--allow-outside-secrets`, on `connect` and `proxy`, lets this profile read password files [outside the profiles directory](profiles.md#paths-and-password-files). It counts for the connect it is given with; a session that is already up is shared as it is.
- **Upgrades.** The control protocol has a version, now 2; a daemon and a client of different versions refuse each other's requests. After an upgrade, a command that finds the old daemon running says so (`` error: the running daemon speaks control protocol 1 and this vpn-client speaks 2: stop it with `vpn-client disconnect --all --stop`, then retry ``). That command still stops a daemon of the previous version, and its sessions end with it (`a_daemon_of_the_older_protocol_is_reported_and_can_still_be_stopped`).

### Prompts

An OpenVPN or IPsec profile without a `password_file`, or an IPsec profile with `otp = "append"`, asks for the password or the one-time code on every connect attempt ([profiles.md](profiles.md#paths-and-password-files)). The daemon relays each prompt to the `connect` or `proxy` command that started the connect, and only to it; that command reads the answer from the terminal without echo:

```text
$ vpn-client connect --profile office
[vpn-client office → vpn.example.com:1194] OpenVPN password for alice:
connected office session-1
```

- **The prefix.** `[vpn-client <profile> → <server>]` comes from the command and the profile, never from the server; the rest of the line is the engine's label, which may carry server text, reduced to printable ASCII so it cannot hold terminal escape sequences. `<server>` is the profile's `remotes` (OpenVPN) or `gateway` (IPsec).
- **Without a terminal** (stdin redirected, a script, a service) the command answers nothing and fails with `error: profile needs a password; run in a terminal or add password_file` (or `profile needs a one-time code; run in a terminal`), exit 1.
- **Waiting.** A prompt waits up to 300 seconds for its answer, the library's interactive timeout; then that attempt fails and the next attempt prompts again. While a prompt is open, another command for the same profile waits for the connect to finish and then shares its session; it never sees the prompt. Pressing Ctrl-C, or any other end of the command, dismisses the prompt and ends the connect. A prompt that is no longer wanted while you type (its attempt ended) prints `the prompt is no longer wanted; press Enter`, and what you typed is not sent. When the request ends with a prompt still open (the daemon stopped, say), the command puts the terminal back as it was, prints the result and exits without waiting for the answer.
- **Reconnects.** The daemon keeps each password it relayed, in memory and zeroized when the session ends, and answers a reconnect's password prompt with the same label with it; a prompt for another secret is not answered with it. A one-time code cannot be reused: a reconnect that needs one fails the session, and `status` shows `failed` with `reauthentication needed: run vpn-client connect --profile <name>`. Run that command to connect again.
- **Foreground.** `proxy --foreground` asks on its own terminal, with the same prefix, every time a prompt comes, a reconnect's included. It reads one prompt at a time: after `the prompt is no longer wanted; press Enter`, the next prompt waits for that Enter.
- **One terminal, one prompting command.** Two commands prompting in the same terminal at once race for its input; see [troubleshooting](troubleshooting.md#password-prompts).

The daemon logs each prompt's label (at `-v`), never an answer.

### Runtime directory and log file

| OS | Runtime directory |
| --- | --- |
| Linux | `$XDG_RUNTIME_DIR/vpn-client`, else `/tmp/vpn-client-<uid>` |
| macOS | `$TMPDIR/vpn-client` |
| Windows | `%LOCALAPPDATA%\vpn-client\run` |

`VPNRS_RUNTIME_DIR` overrides it, for tests and diagnostics. The daemon creates the directory with mode 0700. On unix it must be a real directory (not a symlink) owned by you, with no group or other permission bits; on Windows it must not be a reparse point, must be owned by you, and its DACL may grant only you, SYSTEM and Administrators. Clients refuse a directory that breaks the rule (`clients_refuse_a_runtime_directory_others_can_enter` in [`daemon.rs`](../../crates/vpn-cli/tests/daemon.rs)).

It holds `control.sock` (unix; Windows uses a named pipe), `daemon.lock`, `daemon.pid`, `daemon.secret`, one `profile-<hash>.lock` per profile, and the log file `daemon.log`. The log is readable only by you, is rotated once to `daemon.log.1` at 1 MiB, and never contains keys, the daemon secret or profile contents ([`log.rs`](../../crates/vpn-cli/src/daemon/log.rs)).

`VPNRS_DAEMON_IDLE_SECS` (1 to 3600) overrides the 60-second idle timeout.

## Global options

```text
$ vpn-client --help
In-process VPN client: sessions never touch host interfaces, routes or DNS

Usage: vpn-client [OPTIONS] <COMMAND>

Commands:
  profiles    List and import connection profiles
  connect     Connect a profile in the per-user daemon (started on demand)
  status      List the daemon's sessions
  disconnect  Disconnect a profile, or every session
  proxy       Relay local loopback TCP connections to one remote address through a session
  help        Print this message or the help of the given subcommand(s)

Options:
      --profiles-dir <PATH>  Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
  -v, --verbose...           Log more on stderr (-v info, -vv debug)
  -h, --help                 Print help
  -V, --version              Print version
```

On Windows the usage lines name the binary `vpn-client.exe`. `--profiles-dir` and `-v` work before or after the subcommand. The default profiles directory is listed in [profiles.md](profiles.md#where-profiles-live). Without `-v`, only warnings and errors reach stderr; `RUST_LOG` overrides the level.

## `profiles list`

```text
$ vpn-client profiles list --help
Print one profile name per line

Usage: vpn-client profiles list [OPTIONS]

Options:
      --profiles-dir <PATH>  Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
  -v, --verbose...           Log more on stderr (-v info, -vv debug)
  -h, --help                 Print help
```

It lists file names only and does not check or parse the profiles.

## `profiles import`

```text
$ vpn-client profiles import --help
Convert an OpenVPN .ovpn file into a profile and its key files

Usage: vpn-client profiles import [OPTIONS] --name <NAME> <FILE>

Arguments:
  <FILE>  OpenVPN client configuration (`.ovpn`) to convert

Options:
      --name <NAME>               Name of the new profile (1-64 of A-Z a-z 0-9 _ -)
      --profiles-dir <PATH>       Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
      --force                     Replace an existing profile of that name and its files
  -v, --verbose...                Log more on stderr (-v info, -vv debug)
      --username <USER>           Username for auth-user-pass, instead of the first line of its file
      --insecure-any-server-name  Allow a password profile without verify-x509-name: any server certificate from the CA is accepted
  -h, --help                      Print help
```

It converts an OpenVPN client configuration into the TOML profile `<name>.toml` and its certificate and key files, and prints the profile's path on stdout. The runtime never reads `.ovpn` files; import once, then use the profile. The command is built with the `openvpn` feature (on by default). Which directives are accepted, ignored or refused is listed in [profiles.md](profiles.md#importing-an-ovpn-file).

- Inline blocks (`<ca>`, `<cert>`, `<key>`, `<tls-crypt>`, `<tls-auth>`) and files named by path are written beside the profile as `<name>.ca.crt`, `<name>.crt`, `<name>.key`, `<name>.tc.key` and `<name>.ta.key`, readable by you only. The profiles directory is created when missing.
- A file directive (`ca`, `cert`, `key`, `tls-auth`, `tls-crypt`, `auth-user-pass`) is read only from directly beside the `.ovpn`, never from a subdirectory. Absolute paths, `..`, drive, UNC and device paths, hidden components (`.git`, `.ssh`, ...), components ending in `.` or a space, symlinks anywhere on the path, and anything but a regular file are refused. Each file read is listed on stderr with its line, directive and path.
- A password is never copied. `auth-user-pass <file>` gives the username (the file's first line) and nothing else; `--username` replaces it, and is required when `auth-user-pass` names no file. `--username` without `auth-user-pass`, and `--insecure-any-server-name` when the `.ovpn` sends no password or pins the server, are refused as having no effect. The profile then prompts for the password ([Prompts](#prompts)), and stderr explains how to add a `password_file` instead ([profiles.md](profiles.md#paths-and-password-files)).
- A configuration with `auth-user-pass` must pin the server with `verify-x509-name <name> name`, or the import is refused unless `--insecure-any-server-name` is passed, which sets `insecure_any_server_name = true` in the profile.
- An existing profile or file of the same name is not replaced without `--force`.
- Each ignored directive is printed as a `warning:` on stderr; after 20, the rest are counted in one line. A refusal names the line and the directive, never a value or key, writes nothing and exits with code 2:

```text
error: /home/me/x509-subject.ovpn: line 4: `verify-x509-name` with the type `subject` (the default) is not supported; use `verify-x509-name <common name> name`
```

## `connect`

```text
$ vpn-client connect --help
Connect a profile in the per-user daemon (started on demand)

Usage: vpn-client connect [OPTIONS] --profile <NAME>

Options:
      --profile <NAME>         Profile name
      --profiles-dir <PATH>    Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
      --allow-outside-secrets  Read password files outside the profiles directory (only for a profile you trust)
  -v, --verbose...             Log more on stderr (-v info, -vv debug)
  -h, --help                   Print help
```

It returns once the tunnel is up and prints the profile and session id. Running it again for a connected profile prints the same session:

```text
$ vpn-client connect --profile corp
connected corp session-1
```

A peer that does not answer fails after three attempts of 15 seconds each with backoff between them, about 46 seconds in all: `error: connect timed out after 15s`, exit 1. See [troubleshooting.md](troubleshooting.md#handshake-timeout).

## `status`

```text
$ vpn-client status --help
List the daemon's sessions

Usage: vpn-client status [OPTIONS]

Options:
      --json                 Print JSON (`schema_version` 1) instead of text
      --profiles-dir <PATH>  Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
  -v, --verbose...           Log more on stderr (-v info, -vv debug)
  -h, --help                 Print help
```

With no daemon running it prints `no sessions` (or an empty `sessions` list) and exits 0. The text form is one tab-separated line per session, ending with the protocol and, for a failed session, its last error; do not parse it, use `--json`:

```text
$ vpn-client status
corp	connected	session-1	/home/me/.config/vpn-client/profiles	up 11s	drops in 0 out 0	wireguard
$ vpn-client status --json
{"schema_version":1,"sessions":[{"profile":"corp","profiles_dir":"/home/me/.config/vpn-client/profiles","session_id":"session-1","state":"connected","uptime_s":11,"netstack_drops":{"inbound":0,"outbound":0},"protocol":"wireguard","last_error":null,"legacy_mechanisms":[]}]}
```

A session that fails on its own (a reconnect that is refused, gets another address without `accept_new_address`, or needs a new one-time code) stays listed as `failed`, with its uptime frozen and its `last_error`, until the profile is connected or disconnected again or the daemon exits. It does not keep the daemon from its idle exit.

The JSON document, `schema_version` 1 ([`session_cmds.rs`](../../crates/vpn-cli/src/session_cmds.rs), [`protocol.rs`](../../crates/vpn-cli/src/daemon/protocol.rs)):

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | 1. Adding a field keeps it; removing or renaming one bumps it. |
| `sessions` | array | Sessions sorted by profile name. |
| `sessions[].profile` | string | Profile name. |
| `sessions[].profiles_dir` | string | Canonical profiles directory. |
| `sessions[].session_id` | string | Session id inside the daemon, such as `session-1`. |
| `sessions[].state` | string | `connecting`, `reconnecting`, `connected`, `disconnecting`, `disconnected` or `failed`. |
| `sessions[].uptime_s` | integer | Seconds since the session connected. |
| `sessions[].netstack_drops.inbound`, `.outbound` | integer | Packets the userspace network stack dropped in each direction. |
| `sessions[].protocol` | string | `wireguard`, `openvpn`, `ipsec`, `sstp` or `l2tp`. |
| `sessions[].last_error` | string or null | Why a `failed` session failed, such as `reauthentication needed: run vpn-client connect --profile corp`; `null` otherwise. |
| `sessions[].legacy_mechanisms` | array | Names of the [legacy mechanisms](profiles.md#legacy-compatibility) the session has used, empty for most. `connect` prints a warning for each on stderr, and the text form of `status` adds `legacy: <names>`. |

Ignore fields you do not know; new ones may appear without a version change. `connect_twice_then_status_json_reports_one_session_in_the_schema` checks the document.

## `disconnect`

```text
$ vpn-client disconnect --help
Disconnect a profile, or every session

Usage: vpn-client disconnect [OPTIONS] <--profile <NAME>|--all>

Options:
      --profile <NAME>       Profile name
      --profiles-dir <PATH>  Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
      --all                  Disconnect every session
  -v, --verbose...           Log more on stderr (-v info, -vv debug)
      --stop                 Also stop the daemon (with --all)
  -h, --help                 Print help
```

It prints `disconnected <profile>` per session, including a `failed` one, whose entry it clears. `--profile` for a profile that is not listed is `error: not connected: <name>`, exit 1. `--all` with nothing connected exits 0. `--stop` only works with `--all`.

## `proxy`

```text
$ vpn-client proxy --help
Relay local loopback TCP connections to one remote address through a session

Usage: vpn-client proxy [OPTIONS] --profile <NAME> --listen <SOCKETADDR> --remote <SOCKETADDR>

Options:
      --profile <NAME>         Profile name
      --profiles-dir <PATH>    Directory of `<name>.toml` profiles [default: <config dir>/vpn-client/profiles]
      --listen <SOCKETADDR>    Local loopback address to listen on
  -v, --verbose...             Log more on stderr (-v info, -vv debug)
      --remote <SOCKETADDR>    Address inside the tunnel to relay connections to
      --max-connections <N>    Maximum number of concurrent relayed connections [default: 64]
      --allow-outside-secrets  Read password files outside the profiles directory (only for a profile you trust)
      --foreground             Hold the session in this process instead of the daemon
  -h, --help                   Print help
```

Every TCP connection accepted on `--listen` is relayed to `--remote` through the profile's tunnel until you press Ctrl-C. `--remote` is an IP address and port; host names are not resolved. Port 0 in `--listen` picks a free port; the chosen address is printed:

```text
$ vpn-client proxy --profile corp --listen 127.0.0.1:18080 --remote 10.99.0.1:7
connected session-1
listening on 127.0.0.1:18080
```

By default the listener and the session live in the daemon, and the listener closes when the `proxy` command exits. If `proxy` connected the profile, the profile is disconnected then too; a profile connected earlier with `connect` stays up. `--foreground` holds the session and listener in the `proxy` process itself, without the daemon; it refuses a profile that the daemon has connected.

Safety:

- **Loopback only.** A non-loopback `--listen` such as `0.0.0.0:8080` is refused with exit 2 (`cli_rejects_non_loopback_listen`), because the listener would expose the tunnel to the network.
- **No authentication on the listener.** Any local process, any other user on the machine, and a browser page that can reach the port can relay through the tunnel ([SECURITY_MODEL](../SECURITY_MODEL.md)). Use it on single-user machines, for the time you need it.
- **`--max-connections`** (1 to 65535, default 64) bounds concurrent relays; further connections wait in the listen backlog until a relay ends ([`relay.rs`](../../crates/vpn-cli/src/relay.rs)). Idle connections have no timeout and can hold every slot.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | Runtime error: the tunnel failed or timed out, the daemon could not be started, failed its identity check or speaks another control protocol version, a file could not be read (including a profile name with no file), a prompt with no terminal to answer it, `not connected`. |
| 2 | Usage or profile error: bad arguments, a refused profile or key file ([profiles.md](profiles.md#what-a-refusal-means)), a refused `.ovpn` directive or path in `profiles import`, an existing profile without `--force`, a non-loopback `--listen`, a profile name already connected from another directory. |

Errors are printed on stderr as `error: ...`.

---

Checked on Linux at commit `ff62b37`: every command on this page was run against `vpn-client` built from source, with a WireGuard profile pointing at the in-process loopback test peer the CLI tests use (`TestPeer` in `crates/vpn-wireguard/src/testing/peer.rs`), not a remote server; paths are shortened to `/home/me`. The help blocks are compared with the binary by `cli_help_matches_guide` in [`crates/vpn-cli/tests/cli.rs`](../../crates/vpn-cli/tests/cli.rs).
