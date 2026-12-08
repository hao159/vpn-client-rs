---
phase: 2
title: "OpenVPN lab fixture"
status: completed
priority: P1
effort: 10h
dependencies: []
---

# Phase 2: OpenVPN lab fixture

## Goal

Start a run-owned, stock OpenVPN 2.6 server on the lab VM with a throwaway PKI, prove it and the runner→VM UDP path with independent checks, and tear everything down, keys included, without touching anything else.

## Context

- Reuse the M1 ownership pattern: [`m1-fixture.sh`](../../scripts/interop/m1-fixture.sh) (Docker-assigned host ports read back with `docker port`, keys generated or fed inside containers, label-scoped conflict refusal, key-absence checks), [`run-m1.sh`](../../scripts/interop/run-m1.sh) (exact-test log check, cleanup traps, snapshot comparison), [`env.sh`](../../scripts/interop/env.sh), [`host-snapshot.sh`](../../scripts/interop/host-snapshot.sh).
- Server sketch, image pin and run flags: [lab research §4](../reports/researcher-261207-2324-openvpn-ffi-and-lab.md). Alpine 3.23 ships openvpn 2.6.23; 2.6 defaults: `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`, `allow-compression no`, `tls-version-min 1.2`.

## Files

- Create: `scripts/interop/m2-fixture.sh` (up/down), `scripts/interop/run-m2.sh` (cases, evidence, cleanup), `scripts/interop/m2-server.conf` (template).
- Modify: none of the M1 or bootstrap scripts.

## Tasks

<!-- Red team: oracle needs TUN and must cross the runner→VM path; per-case isolation; key hygiene on the VM -->

- [x] PKI per run with plain `openssl` under `target/interop-m2/<run>/pki` (mode 0700, keys 0600): ECDSA P-256 CA, server cert (EKU serverAuth), one client cert for our prototype (CN `vpnrs-proto`) and a separate one for the oracle (CN `vpnrs-oracle`), validity two days. Delete `ca.key` immediately after signing. Never commit or print key material.
- [x] Key transport: feed the server and oracle keys into their containers with `docker exec -i … sh -c 'umask 077; cat > …'` (the M1 pattern). No host bind mounts on the VM, so nothing key-bearing lives outside a run-labelled container. Teardown deletes local `pki/*.key` and verifies no key files remain locally or in VM paths the run touched.
- [x] Server: `alpine:3.23` container with `NET_ADMIN` and `/dev/net/tun`, run-labelled network and container names, `1194/udp` published to a Docker-assigned VM port (`<vm-ip>::1194/udp`) read back and exported. Config: `topology subnet`, `server 10.208.0.0 255.255.255.0`, `dh none`, `data-ciphers AES-256-GCM:CHACHA20-POLY1305`, `remote-cert-tls client`, `client-config-dir` with `ifconfig-push` pinning `vpnrs-proto` to `10.208.0.2` and `vpnrs-oracle` to `10.208.0.3`, `push "dhcp-option DNS 10.208.0.1"`, `keepalive 10 60`, `explicit-exit-notify 1`, no `compress`/`comp-lzo`, `verb 3`. The tunnel subnet lives in the server container's namespace; the collision check covers the run's Docker bridge subnet instead. Echo: `socat TCP-LISTEN:7,bind=10.208.0.1,reuseaddr,fork EXEC:cat`.
- [x] Oracle case `run-m2.sh oracle`: a run-labelled container with `NET_ADMIN` and `/dev/net/tun` (a stock client needs a real TUN; only our client is TUN-free) runs stock `openvpn` 2.6 as a client against `<vm-ip>:<published port>`, not the container IP, then `nc 10.208.0.1 7` round-trips a run-scoped marker. The oracle container is removed before any Cargo case starts.
- [x] Runner-side reachability probe before any Cargo case: send one `HARD_RESET_CLIENT_V2` datagram from the runner to the published port and require a `HARD_RESET_SERVER_V2` reply. A failure is reported as a lab blocker, not a prototype failure.
- [x] Capture once, for phase 3's offline refusal test, the PUSH_REPLY a stock 2.6 server sends with `push "compress stub-v2"` (a temporary, separately labelled server container using the oracle client at `verb 4`; sanitized text only, no keys) and store it as a test fixture.
- [x] Known-answer capture for phases 3–4: one oracle run at `verb 7` with `tls-version-max 1.2` records the server-side key material and a sample data packet into the run directory only (never committed); phase 3 derives offline vectors from it with throwaway keys regenerated for the committed fixture. If `verb 7` does not print what is needed, record that and rely on the mandatory live steps in phases 3–4 as the independent evidence; no separate vector tool is written. <!-- Updated: Validation Session 1 - KAT fallback -->
- [x] `run-m2.sh` mirrors `run-m1.sh`: refuse root, require `VPNRS_VM`, restricted run directory, EXIT/signal cleanup installed before creating resources, fail on name/label conflicts instead of deleting unknown resources, teardown by run label, host snapshot before/after compared even on failure, original status preserved, exactly-one-test log check for Cargo cases (wired in phase 5).
- [x] Export to Cargo tests through `VPNRS_OVPN_*` variables holding paths and public values only (endpoint, CA path, prototype cert/key paths, expected address `10.208.0.2/24`); no secrets in env or args (ADR 0005).

## Verification

- `bash -n scripts/interop/m2-fixture.sh scripts/interop/run-m2.sh`
- `bash scripts/interop/run-m2.sh oracle` with `VPNRS_VM` set: marker echoed via the published port, probe answered, all run-labelled resources absent afterwards, no key files left, host snapshot unchanged.
- Exercise a partial bring-up failure followed by a clean rerun, and two back-to-back runs (no port or address collision).

## Risk

The VM firewall may block Docker-assigned UDP ports; the probe distinguishes this from client bugs. Reserve allowed ports with the lab owner if needed rather than changing client networking. If Alpine 3.23 is unavailable, use `debian:trixie-slim` (openvpn 2.6.14) and record the version.
