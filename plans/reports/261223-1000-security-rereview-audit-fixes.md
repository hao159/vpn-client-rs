# Second review of the audit fixes

**Outcome: findings 1, 2, 4, 5, 6, 7 and 9 are fixed; no way around those fixes was found.** Finding 3 stops the reported attack, but refuses some profiles that the guide says work, and has two gaps. Findings 12 and 13 each have an unfixed sibling. Nothing here is Critical or High.

- **This is an AI review, not a professional security audit.**
- Scope: the uncommitted diff on `test/routeros-interop-lab` (base `9f2d662`), read on 2026-12-23. The tree was still being edited (a UDP bind check and its test were removed meanwhile; that removal is sound).
- No cargo test was run by this review, because the host was under load from another run. "Reproduced" means the real `is_inside`, copied from the source and run alone on Linux. All else is traced in the source.
- **Afterwards:** M1, L1 and I2 are fixed (`90ae489`, `00fbc8b`), as is I1 (`f188bf3`). L2, L3, L4 and L5 are described in the documents. `push.rs` got its test; the log level in I3 and the last second in I4 stay as they are. I2 has no test of its own. These changes were not reviewed again.

## Findings

### Medium

**M1. The daemon refuses password files that are inside the profiles directory** (reproduced; fails safe)
`crates/vpn-client/src/profile.rs:564` (`is_inside`), `crates/vpn-cli/src/daemon/mod.rs:1035` (`session_key`)
- The daemon resolves links in the directory; the path in the profile keeps them. The two are compared as text.
- Scenario: `~/.config` is a link into a dotfiles folder and the profile has `password_file = "/home/u/.config/vpn-client/profiles/x.pass"`. `proxy --foreground` accepts it, `connect` refuses it. The guide promises that an absolute path below the directory works.
- The same happens in the library with a relative directory, and with a directory given with `..`. By reading: on Windows also with different letter case or an 8.3 name.
- Harm: the message suggests `--allow-outside-secrets`, so users switch the protection off for a file that was fine.
- Fix: if the text does not match, compare the canonical directory with the canonical **parent** of the file. On Windows only after the checks of `key_path`, so that no network path is touched. The smaller choice is to accept relative paths only and say so.

### Low

**L1. A linked folder inside the profiles directory leads outside** (reproduced for the path check; final read traced)
`profile.rs:564`, `profile/files.rs:206`
- `password_file = "sub/token"` with `sub` linked to another folder passes. The link rule and `O_NOFOLLOW` cover only the last part of the path.
- Scenario: a profile is delivered as an archive or a repository that contains the link, and the user unpacks it in the profiles directory.
- ADR 0005 says "Links are covered by the existing rule for the file itself". That is not so for folders.
- Fix: the canonical comparison of M1 closes this too. Otherwise correct the ADR and list it as a known limit.

**L2. WireGuard's `preshared_key_file` is not checked, but the documents say it is** (traced)
`profile.rs:596` reads it as `WireGuardKey`; the check covers only `FileKind::Password`
- ADR 0005 says "a password or a pre-shared key ... in every protocol"; SECURITY_MODEL says the same. The guide names the right three fields.
- Little risk: the file must hold a 32-byte base64 key, and it is never sent.
- Fix: check this field too, which matches the owner's wording, or name the exception in both documents.

**L3. An unanswered password can cause more pushes than the changelog says** (traced)
`crates/vpn-ipsec/src/handshake.rs:1567`, `crates/vpn-core/src/session.rs:501`
- The retry stays within the policy: 3 attempts by default, 10 with `RecoveryPolicy`. Within one attempt the password step runs once; a timeout there returns and does not restart.
- A gateway that pushes while `push_wait` is unset can therefore send 3 pushes on a plain connect and 10 in a recovery. CHANGELOG says "it may send a second one".
- Fix: say "one for each attempt" in CHANGELOG, SECURITY_MODEL and ADR 0008.

**L4. After an accepted push or code, a network failure is still retried** (traced; older than this diff)
`handshake.rs`, last `Err(e)` arm of the `IKE_AUTH` loop, and `exchange_failure`
- Only a timeout while waiting for the verdict is `Rejected`. A timeout in the next rounds, or a fatal socket error during the wait, is `Timeout` or `Engine`, and both are retried. The user is pushed or asked again.
- The edited SECURITY_MODEL row still says that "every failure is `Rejected`".
- Fix: remember that a push or code was used and map every later failure, or correct the row.

**L5. Random ports can meet a connection the server still remembers** (traced; new with the fix of finding 2)
`crates/vpn-netstack/src/ports.rs:44`
- Before, a port came back only after 16384 others. Now each new connection hits one of `k` connections in TIME-WAIT at the same server with chance `k`/16384. smoltcp sends no timestamps, so about half of those hits should cost a reset and a retry of about 1 s.
- Matters only with many short connections to one server that closes first: 1000 of them give about 3 %.
- Fix, if wanted: skip recently released ports (RFC 6056 discusses this). Accepting it is reasonable.

### Info

- **I1. Sibling of finding 13:** SSTP still sends one event for each dropped packet (`crates/vpn-sstp/src/link/engine.rs`, `dropped` in `run`). The other engines count and report periodically.
- **I2. Sibling of finding 12:** `redundant_child` (`crates/vpn-ipsec/src/driver.rs`, `install_our_child`) gets `retire_at` only when the gateway deletes it. After a rekey collision with a gateway that never does, it receives without end. The same block in `timers` could cover it.
- **I3. Tests that prove less than their name:**
  - `only_the_first_malformed_push_reply_is_a_warning` checks only the counter. It passes if every message is a warning.
  - The new `ifconfig` check in `push.rs` has no test of its own. Without it the network stack still refuses multicast, broadcast and unspecified addresses, but not loopback.
- **I4.** AnyConnect loses the drop count of the last second when a session ends. The other engines do too.

## Checked and sound

**Network stack**
- With the enabled smoltcp features, `Interface` holds only the clock, generator, device limits, addresses, routes and `any_ip` (never set here). `reseed` rebuilds or sets all that is used. There is no neighbour cache, fragment buffer, multicast or SLAAC state. Sockets, timers and `tx_blocked` live elsewhere.
- Blocked sending: ingress never asked for free capacity, before or after. Answers that find the channel full are dropped and counted as before.
- The ingress loop is bounded: the queue is filled only under the same lock, with at most one batch and one packet.
- smoltcp draws a sequence number in two places, `connect` and a SYN in LISTEN. Each now follows a new 64-bit seed, one draw per seed. The generator's other output, the IPv4 id, is not sent (the id is 0).
- Cost with a listener: one small allocation, one interface and one OS random call per packet, plus one per poll. Without a listener only per connect. The client façade does not expose listeners.
- `validate` matches smoltcp's panic condition for both families and is stricter only for the unspecified address. It covers every protocol; a refusal stops the driver cleanly.
- Fragments are copied before they are held, so the 1 MiB limit counts real memory.

**OpenVPN.** `read_tls` returns 0 for non-empty input only after `close_notify`. The result is a retryable error, or `TunnelLost` once established, never a final refusal. rustls honours `close_notify` only once application data may flow, so nobody on the path can trigger this without the server's keys. The EAP-TLS code already had the check; no other code drives `read_tls` by hand.

**IKEv2 child.** No busy loop: after expiry the deadline uses `retire_at`, and the one-second report wakes the driver in the other case. If the gateway rejects the new SA after the old one expired, the tunnel ends as before, one step earlier. A rekey in progress is not disturbed.

**IKEv1.** All `Schedule::new` calls are limited; the arithmetic cannot overflow at 365 days. A notify can still only shorten the ISAKMP lifetime.

**AnyConnect.** The timer exists only while drops are pending. `select!` picks at random, so a flood cannot starve it, and `next_event` can be cancelled safely.

**Profiles.** `password_file` (OpenVPN, IPsec, SSTP, L2TP), `psk_file` and `ppp_password_file` all reach the check, before any file is opened. `..`, `\x`, `C:x`, UNC and device paths are refused (Windows forms by reading only). The `.ovpn` import writes no password file and is unaffected. The profile cannot set the opt-out.

**Daemon protocol.** The field is left out when false and defaults to false. New client with an older version 2 daemon: ignored, and that daemon has no check. Older client with a new daemon: outside files are refused. Neither weakens the new build.

**CI.** `behind_by` = 0 for `rev...main` means that upstream `main` contains the revision. The fuzz crate is tied to the same revision by `fuzz.yml`. The GitHub call was not run.

**Tests.** By reading, the other new tests fail without their fix: sequence numbers, fragments, addresses, `close_notify`, IKEv1 lifetime, expired child SA, IKEv2 retry, AnyConnect events, password path.

## Unresolved questions

1. M1 and L1: compare canonical paths, or accept relative paths only?
2. L2: does the owner's "PSK files" include WireGuard's `preshared_key_file`?
3. L4: fix the behaviour or the sentence in SECURITY_MODEL?
4. Windows and macOS path behaviour was not run on real machines.
