# Phase 2 evidence: OpenVPN lab fixture

Date: 2026-12-08 · Lab: shared Docker VM `10.222.1.115` (Docker 29.6.1) · Runner: non-root Linux, OpenSSL 3.5.9.

## Deliverables

- `scripts/interop/m2-fixture.sh` with the subcommands `up [run-id]`, `oracle [strict|capture]`, `probe`, `server-log`, `env` and `down [run-id]`.
- `scripts/interop/run-m2.sh` with the cases `oracle`, `probe`, `smoke`, `data`, `echo`, `all`, `capture-compress`, `capture-kat` and `check-exact-filter`.
- `scripts/interop/m2-server.conf`, the server template. Each variant appends lines to it.
- `crates/vpn-openvpn/tests/fixtures/push-reply-lab.txt` and `push-reply-compress-stub-v2.txt`. Each holds one verbatim PUSH_REPLY line. Neither contains an auth-token.

The server image is `alpine:3.23` (Alpine 3.23.8), running OpenVPN 2.6.23. The `debian:trixie-slim` fallback was not needed.

## Live runs (sanitized)

| Run | Result |
|-----|--------|
| `run-m2.sh oracle` ×3 (ports 32796, 32797, 32803; with `VPNRS_M2_WRITE_FIXTURE=1` on the first) | PASS: marker echoed over 10.208.0.1:7 via `<vm-ip>:<published port>`, probe answered, teardown PASS, host snapshot PASS |
| Back-to-back (two runs) | PASS: distinct Docker-assigned ports, no collisions |
| Injected failure after `keys` and after `network` | Exit 1 with rollback; teardown PASS; 0 `vpnrs.m2` containers or networks left; host snapshot PASS |
| Clean rerun (`run-m2.sh probe`) | PASS |
| `m2-fixture.sh up <id>` twice | The second call refused on a name conflict, and the live server kept running |
| `env`, `probe`, `server-log`, `down`, `down` again | PASS; `down` is idempotent |
| `run-m2.sh smoke` / `all` | Exit 2 ("not wired yet") before any VM resource is created |
| `capture-compress` and `capture-kat` | PASS; both torn down cleanly |

Probe evidence: `HARD_RESET_SERVER_V2 (opcode 8, key_id 0, 26 bytes, ack_len 1, acknowledges our session id)`.

The bridge subnet the run got was 172.22.0.0/16. The check confirmed it does not overlap 10.208.0.0/24.

## Captures

- Lab PUSH_REPLY (oracle CN `vpnrs-oracle`, so `ifconfig 10.208.0.3`): `PUSH_REPLY,dhcp-option DNS 10.208.0.1,route-gateway 10.208.0.1,topology subnet,ping 10,ping-restart 60,ifconfig 10.208.0.3 255.255.255.0,peer-id 0,cipher AES-256-GCM,protocol-flags cc-exit tls-ekm dyn-tls-crypt,tun-mtu 1500`
- The compression variant adds `compress stub-v2` after the DNS option. The stock 2.6 client accepted it (`compression: 'stubv2'`). It did not refuse.
- Known-answer run (verb 7, `tls-version-max 1.2`). The control channel used `TLSv1.2 ECDHE-ECDSA-AES256-GCM-SHA384`. The raw logs and `kat-server.pcap` (6217 bytes) stay in the run directory only, with mode 0600.
  - Printed: `Master Encrypt/Decrypt (cipher, AES-256-GCM, 256 bits): <32 B hex>` and `Outgoing/Incoming Data Channel: CIPHER KEY: <32 B hex>`.
  - Also printed: the dynamic tls-crypt CIPHER and HMAC keys, 32 B each.
  - Shown empty: `Master Encrypt (hmac, [null-digest], 0 bits):`. This means the AEAD implicit IVs are **not** printed.
  - Not printed: the raw EKM output and the TLS master secret.

## Constraints honoured

- Every resource on the VM carries the run label `vpnrs.m2.run=<id>`. There are no bind mounts. Keys are fed into containers with `docker exec -i … umask 077; cat`.
- `ca.key` is deleted right after signing. The server and oracle keys are deleted locally once they have been copied into their containers. Before each deletion, the script checks with `git grep` that the key's PEM body does not appear anywhere in the tree.
- The runner's routes, interfaces and resolver were unchanged on every run, confirmed by the host snapshot.
- The VM pulled the `alpine:3.23` image. That image is not label-owned and was left in place.

## Unresolved questions

1. Since the implicit IVs are not logged, offline DATA_V2 vectors cannot be derived from the verb 7 capture alone. This plan's fallback applies: rely on the mandatory live steps.
2. The server pushes `protocol-flags … dyn-tls-crypt` even though tls-crypt is not configured. It does so presumably in response to the stock client's `IV_PROTO` bits. Phase 3 should confirm the prototype advertises only what it implements, and that the server then leaves `dyn-tls-crypt` out.
