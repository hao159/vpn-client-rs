---
phase: 2
title: "strongSwan lab fixture"
status: completed
priority: P1
effort: 20h
dependencies: []
---

# Phase 2: strongSwan lab fixture

## Goal

Start a run-owned stock strongSwan 6.0.1 gateway with userspace ESP on the lab VM, behind one published UDP port, with a throwaway PKI and EAP users. Prove it and the runner→VM path with independent checks, capture a known-answer key log pinned to the client's cipher suite, and tear everything down, secrets included. No kernel IPsec module may be loaded, and no other VM state may change.

## Context

- Reuse the M2 ownership pattern ([`m2-fixture.sh`](../../scripts/interop/m2-fixture.sh): run id rules, label-scoped conflict refusal, `feed_file` over `docker exec -i`, Docker-assigned ports via `publish_spec`, `check_tree_for_keys`, failure injection; [`run-m2.sh`](../../scripts/interop/run-m2.sh): exact-test log check, cleanup traps, snapshot comparison). [`env.sh`](../../scripts/interop/env.sh) and [`host-snapshot.sh`](../../scripts/interop/host-snapshot.sh) are reused as is.
- `m2-fixture.sh` cannot be sourced: its dispatcher and root check run at the top level (`m2-fixture.sh:25-50`, `:655`). Copying its helpers a third time is not acceptable (M1 already duplicates several), so the helpers M3 needs move into a new shared library that only the M3 scripts source. M1 and M2 stay untouched; moving them onto the library is recorded as follow-up debt.
- Lab design: [FFI and lab research §2–§5](../reports/researcher-261208-0510-ikev2-ffi-and-lab.md). User decision: userspace ESP (`kernel-libipsec` over the container's TUN device), never kernel XFRM on the shared VM.
- The M2 installer uses `--no-install-recommends` (`m2-fixture.sh:149`), and Debian ships `eap-mschapv2` in `libcharon-extauth-plugins`, which is only a Recommends of `strongswan-libcharon` `[UNVERIFIED until the plugin check runs]`.

## Files

- Create:
  - `scripts/interop/lib-fixture.sh`: shared helpers parameterised by prefix, label and port: `die`, `is_numeric_ip`, `resolve_vm_ip`, `format_endpoint`, `publish_spec`, `load_state`, `feed_file`, `remove_owned_resources`, `check_no_conflicts`, `wait_for_log`, `verify_exact_test_log`, `run_exact_live_test`.
  - `scripts/interop/m3-fixture.sh` (`up|oracle|probe|server-log|sas|env|down`).
  - `scripts/interop/run-m3.sh` (cases, evidence, cleanup).
  - `scripts/interop/m3-swanctl.conf`, `scripts/interop/m3-strongswan.conf` (templates).
  - `scripts/interop/m3-seccomp.json`.
  - `scripts/interop/m3-kat-check.py`: KAT extractor and schema check, run with `python3 -I`.
- Modify: none of the M1 or M2 scripts.

## Tasks

<!-- Red team: pinned KAT suite, real dump format, seccomp prevention and positive libipsec proof, exact-value leak check, EAP plugin package, typed per-user connections, lease hygiene, retry variant, MSK vector, shared shell library -->

- [x] Preflight (read-only, before any resource): record `docker info` (rootless or not, from `SecurityOptions`) and whether `xfrm_user`, `esp4` and `af_key` appear in the VM's `/proc/modules` in the run state. A rootless daemon is reported, not silently accepted. The run fails if it cannot read either value.
- [x] Naming: label `vpnrs.m3.run`, names `vpnrs-m3-<run>-*`, tunnel subnet `10.209.0.0/24` (gateway inner address `10.209.0.1` on `lo`), and the M2 bridge-subnet overlap check. Refuse to start on any name or label conflict.
- [x] PKI per run with plain `openssl` under `target/interop-m3/<run>/pki` (directory mode 0700, keys 0600):
  - an ECDSA P-256 CA;
  - a gateway certificate with `subjectAltName=DNS:vpnrs-m3-gw.test` and EKU serverAuth plus `id-kp-ipsecIKE`;
  - validity two days.

  Delete `ca.key` immediately after signing.
- [x] EAP users: random 24-character passwords for `vpnrs-proto@vpnrs-m3.test`, `vpnrs-oracle@vpnrs-m3.test` and `vpnrs-retry@vpnrs-m3.test`, written 0600 to the run directory. Feed them into each container only through `feed_file` (`umask 077; cat > …`): the gateway's `secrets.conf` gets all three, and the oracle container gets its own. Passwords never appear in arguments, environment variables, logs or `docker inspect`.
- [x] Gateway container: `debian:trixie-slim` pinned by digest.
  - Packages: `strongswan-charon strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins socat`, plus `iproute2` from the shared installer.
  - Before charon starts, check that the plugin files for `eap-mschapv2`, `eap-identity`, `kernel-libipsec` and the crypto provider exist. After it starts, the charon "loaded plugins" line must list them, and an MD4/DES self-check through the provider must pass (OpenSSL 3 keeps them in the legacy provider). Record `dpkg -s strongswan-charon` and the plugin line in the state file.
  - Flags: `--cap-add NET_ADMIN`, `--device /dev/net/tun`, `--sysctl net.ipv4.conf.all.rp_filter=2`, `--security-opt seccomp=m3-seccomp.json`.
  - Port: publish only `<vm-ip>::4500/udp` and read back the assigned port.
  - `strongswan.conf` (static, checked into the template): an explicit plugin `load` list with `kernel-libipsec` ahead of `kernel-netlink`, and a file log at level 2 by default.
  - `swanctl.conf`: one connection per EAP user, each with `version = 2`, `encap = yes`, `send_cert = always`, `dpd_delay = 30s`, `local { auth = pubkey, id = vpnrs-m3-gw.test }`, and `remote { auth = eap-mschapv2, id = <user>, eap_id = <user> }` with the RFC 822 user id. There is no `%any` connection.
    - `rw-proto`: `proposals = default`, pool `10.209.0.2`, `dns = 10.209.0.1`.
    - `rw-oracle`: pool `10.209.0.3`.
    - `rw-retry`: `proposals = aes256gcm16-prfsha384-ecp384`, so our ECP-256 KE draws `INVALID_KE_PAYLOAD`; pool `10.209.0.4`.
    - Every child has `local_ts = 10.209.0.1/32`.
  - Echo: `socat TCP-LISTEN:7,bind=10.209.0.1,reuseaddr,fork EXEC:cat`.
- [x] Prevent kernel module loads; detecting them afterwards is not enough. `m3-seccomp.json` is Docker's default profile plus rules that return `EPERM` for `socket(AF_KEY, …)` and for `socket(AF_NETLINK, *, NETLINK_XFRM)`. With them, neither charon nor `ip xfrm` can trigger an `xfrm_user` or `af_key` autoload. The gateway and the oracle both run with it. The VM's `/proc/modules` is compared before `up`, right after charon starts, and after `down`; any change fails the run. The fixture never runs `modprobe`.
- [x] Positive userspace-ESP proof, checked after the oracle's CHILD SA is up and recorded as evidence:
  - the charon log names `kernel-libipsec` as the IPsec backend;
  - the libipsec TUN device (`ipsec0`) exists in the gateway;
  - its packet counters in `/sys/class/net/ipsec0/statistics` grow across the oracle echo.

  A failure is a lab defect.
- [x] Oracle `m3-fixture.sh oracle`:
  - Run a run-labelled container from the same image with `NET_ADMIN`, `/dev/net/tun`, libipsec and the seccomp profile.
  - Configure swanctl with `remote_addrs = <vm-ip>`, `remote_port = <published port>`, `local_port = 4500`, `encap = yes`, `vips = 0.0.0.0`, `id = vpnrs-oracle@vpnrs-m3.test`, EAP-MSCHAPv2, and the gateway CA plus `id = vpnrs-m3-gw.test`.
  - Run `swanctl --initiate --child net --timeout 20`, then round-trip a run-scoped marker through `10.209.0.1:7`. Require `IKE_SA … established` and `CHILD_SA … established` in the gateway log, and the oracle's virtual IP `10.209.0.3`, which proves selection by user.
  - Run `swanctl --terminate --ike` before removing the oracle container.
- [x] SA hygiene: `m3-fixture.sh sas` lists the gateway's SAs with `swanctl --list-sas`. Before each Cargo case, `run-m3.sh` asserts that no SA remains for that case's user, so a leaked lease fails as a lab defect, not as `INTERNAL_ADDRESS_FAILURE`.
- [x] Probe `m3-fixture.sh probe`: send one crafted IKE_SA_INIT from the runner with `python3 -I`. It carries the non-ESP marker, an AES-GCM-256/SHA2-256/X25519 proposal, a random KE and a nonce. Any response with our SPIi, exchange 34 and the response flag passes: a full reply, `INVALID_KE_PAYLOAD`, `NO_PROPOSAL_CHOSEN` or `COOKIE`. No reply is reported as a lab blocker, not a prototype failure.
- [x] Sanitizer for strongSwan's real format (`memory.c` and `file_logger.c` at tag 6.0.1):
  - Redact the dump header `=> [0-9]+ bytes @ (0x)?[0-9a-fA-F]+$`.
  - Redact every following dump row, which carries the logger prefix: an optional timestamp, then a `NN[XXX]` thread and group tag, then a row index, then uppercase hex pairs and an ASCII column.
  - Redact all EAP passwords by exact value, and any 32-or-more-character hex run.

  The sanitizer test uses dump lines copied from a real level-4 run in the run directory, with values replaced. After every KAT run, grep the sanitized log for every value in `kat.txt` and for each password with `grep -F`. Any hit fails the run.
- [x] Known-answer capture `VPNRS_M3_VARIANT=kat`:
  - Run one oracle with `proposals = aes256gcm16-prfsha256-ecp256` and `esp_proposals = aes256gcm16` at `ike 4, chd 4, enc 3, net 3`, into the run directory only.
  - `m3-kat-check.py` checks the negotiated IKE and ESP proposals in the gateway log and fails unless they are exactly the pinned AEAD suite.
  - It then writes `kat.txt` with a fixed schema: only the keys `ke_secret`, `ni`, `nr`, `spi_i`, `spi_r`, `skeyseed`, `sk_d`, `sk_ei`, `sk_er`, `sk_pi`, `sk_pr`, `child_enc_i`, `child_enc_r`, and no other line.
  - Check whether strongSwan logs the EAP-MSCHAPv2 MSK at this level. If it does, add `msk` to the schema as the independent MSK vector for phase 4. If it does not, record that in the run notes.
  - If 6.0.1 does not print a needed value, record which one; phase 4's live smoke stays the independent evidence for it.
  - The raw level-4 log is deleted at `down` after `kat.txt` passes its checks.
- [x] Retry variant `VPNRS_M3_VARIANT=retry`: set `charon.cookie_threshold = 1` so the first IKE_SA_INIT draws a `COOKIE`, and use `rw-retry` for `INVALID_KE_PAYLOAD`. The phase 4 retry live case uses it.
- [x] Exact-value leak check `check_tree_for_secrets`, run before `down` deletes anything: `git grep --untracked -F -f` over the whole tree for the run's PEM key bodies, the EAP passwords and every `kat.txt` value. The only path allowed to hold `kat.txt` values is `crates/vpn-ipsec/tests/fixtures/kat-strongswan-6.0.1.txt`, and only when that file passes the schema check in `m3-kat-check.py`. Passwords and key bodies are allowed nowhere.
- [x] `run-m3.sh` mirrors `run-m2.sh` through `lib-fixture.sh`:
  - refuse root and require `VPNRS_VM`;
  - a restricted run directory, with EXIT and signal cleanup installed before any resource is created;
  - teardown by run label;
  - host snapshot and VM `/proc/modules` before and after, compared even on failure, preserving the original exit status;
  - an exactly-one-test log check for Cargo cases (wired up in phases 4–6).
- [x] Export to Cargo tests through `VPNRS_IPSEC_*` variables holding paths and public values only: endpoint, CA path, gateway identity, EAP identity, password file path (0600), expected address `10.209.0.2/32`, and a run-scoped `VPNRS_IPSEC_MARKER`. No secret goes into environment variables or arguments (ADR 0005).
- [x] Rollback tests with `VPNRS_M3_FAIL_AFTER_STEP=pki|network|gateway|secrets`: each leaves no container, network or local key or password file.

## Verification

- `bash scripts/interop/run-m3.sh oracle` and `bash scripts/interop/run-m3.sh probe` with `VPNRS_VM` set: both pass; the host snapshot is unchanged; VM `/proc/modules` is unchanged at all three checkpoints; the userspace-ESP proof is recorded.
- `VPNRS_M3_VARIANT=kat bash scripts/interop/run-m3.sh oracle` produces a schema-valid `kat.txt` for the pinned suite. The sanitized log contains no `kat.txt` value and no password.
- After `down`: no `vpnrs.m3.run` resources on the VM, and no `*.key`, password file or raw level-4 log under the run directory.
- `shellcheck scripts/interop/lib-fixture.sh scripts/interop/m3-*.sh scripts/interop/run-m3.sh`.

## Risk

- If libipsec cannot run as a responder under the seccomp profile, fix the plugin `load` list, not the profile. If no configuration works, that is stop condition 4.
- If the preflight reports `xfrm_user` already loaded by another tenant, the module check is "unchanged", and the positive userspace-ESP proof carries the evidence.

## Implementation notes (2026-12-08)

Live evidence on the lab VM (kernel 5.15, rootful Docker 29.6.1): `run-m3.sh oracle`, `run-m3.sh kat`, and `run-m3.sh rollback pki|network|gateway|secrets` all pass, with an unchanged host snapshot. VM `/proc/modules` was already `xfrm_algo xfrm_user` (another tenant) and stayed unchanged at all three checkpoints. The oracle echo grew gateway `ipsec0` counters from 4 to 14 packets, and `ip xfrm state` fails with EPERM under the seccomp profile.

Findings and deviations, each checked against strongSwan 6.0.1 source or a live run:

- **MSK is in the KAT.** `keymat_v2.c` `get_psk_sig` dumps `secret %B` at `ike 4` for every AUTH it builds or verifies; after EAP that secret is the MSK. `kat.txt` therefore has a 14th key, `msk` (64 bytes; all dumps must agree), as phase 4's independent MSK vector. `GenerateMSK` in `eap_mschapv2.c` lays it out as MasterReceiveKey, MasterSendKey, 32 zero bytes.
- **One IKE proposal per variant, not per connection.** All connections share one `%any...%any` IKE config, and charon picks it at IKE_SA_INIT before it knows the remote id (live: three candidates at prio 28, the first wins, ECP_256 accepted). A per-connection ECP-384 proposal on `rw-retry` therefore never applies. The retry variant instead sets every connection's IKE proposal to `aes256gcm16-prfsha256-prfsha384-ecp384-x25519`. `rw-retry` remains for the user-to-pool mapping.
- **Cookie mode needs a half-open SA.** `receiver.c` `cookie_required` compares the half-open count with `cookie_threshold`, and 0 disables cookies, so the first request on an idle gateway never draws a COOKIE. In the retry variant, `up` leaves one half-open SA from a priming probe (X25519, kept by `half_open_timeout = 600`) and checks that a second probe draws a COOKIE. Live: COOKIE first, then INVALID_KE_PAYLOAD suggesting group 20 (ECP_384) once the cookie is echoed.
- **MD4/DES self-check** is the charon line `providers loaded by OpenSSL: legacy default` plus the oracle's `EAP method EAP_MSCHAPV2 succeeded, MSK established`; the image has no `openssl` CLI.
- **Sanitizer test.** The self-test builds dump lines in the exact `memory.c`/`file_logger.c` format, and the real level-4 log parses with every dump's byte count matching its header. Raw dump rows are not copied into the repo.
- **swanctl plugins.** `swanctl` gets its own `load` list in `strongswan.conf`; without it, it tries libstrongswan's built-in list and logs "failed to load" for each absent plugin.
- `shellcheck` 0.11.0 (static release binary, run from outside the repo) is clean for `lib-fixture.sh`, `m3-fixture.sh` and `run-m3.sh`.
