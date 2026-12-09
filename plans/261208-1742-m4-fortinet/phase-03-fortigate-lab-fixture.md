---
phase: 3
title: "FortiGate lab fixture"
status: in-progress
priority: P1
effort: "30h"
dependencies: [2]
---

# Phase 3: FortiGate lab fixture

## Goal

Run a FortiOS 8.0.x permanent-trial FortiGate-VM as a run-owned gateway on the shared lab VM, reachable through published UDP 500/4500, with certificate-authenticated IKEv2 dial-up configurations for an ECDSA and an RSA gateway. Everything a run creates is torn down afterwards, the host snapshot is unchanged, and the user's FortiCloud password is never stored anywhere.

## Lab facts (checked 2026-12-08, read-only)

- The lab VM (`hao@10.222.1.115`) is a Proxmox KVM guest: 4 vCPU, 15 GB RAM, 34 GB free, Docker 29.6.1.
- It has no `/dev/kvm` and no vmx/svm; AES-NI, AVX2 and `/dev/net/tun` are present.
- Host QEMU 6.2 is too old for TCG AVX, so the container ships QEMU ≥ 7.2.
- Trial limits: 1 vCPU, 2 GB RAM, 3 interfaces, 3 policies, 3 routes.
- A trial license is bound to one VM. Re-requesting it fails until the old VM is decommissioned in FortiCloud Asset Management.

## Files to Create / Modify

- Create: `scripts/interop/m4-fixture.sh` (container build, golden-image steps, per-run up/down, oracle checks), `scripts/interop/run-m4.sh` (runner), `scripts/interop/m4-fortigate/Dockerfile` (Debian trixie + QEMU ≥ 7.2), `scripts/interop/m4-fortigate/base-config.txt` (FortiOS CLI with no secrets), `scripts/interop/m4-freeradius/` (config for the MFA cases)
- Reuse without change: `scripts/interop/lib-fixture.sh`: `check_tree_for_values` (leak check) and `remove_labelled_resources` (teardown). Add a helper there only when two fixtures need it. <!-- Red Team: reuse by name -->

## Tasks & Steps

1. **User prerequisites (gate).**
   - The user creates a free FortiCloud account and downloads the FGVM64 KVM 8.0.x (≥ 8.0.2) package.
   - They copy `fortios.qcow2` to the lab VM's `target/interop-m4/golden/base.qcow2`.
   - The script checks the image's SHA-256 against the value the user records in an untracked file, and never downloads anything itself.
2. **TCG spike, before activation (time-boxed to 6 h).** <!-- Red Team: lab mechanics -->
   - Boot a throwaway overlay of `base.qcow2` with `-accel tcg -cpu max -smp 1 -m 2048`, a pinned `-uuid` and SMBIOS serial, and slirp with `restrict=on` plus host forwards for UDP 500/4500 and TCP 22 (management, bound to the VM's loopback only).
   - Record the boot time.
   - Check that the console reaches login and that a phase 1 proposal with `aes256gcm-prfsha384` and DH 20 is accepted by the unlicensed config, if FortiOS allows editing before activation.
   - Test the per-run restore mechanism on this throwaway overlay: an external VM state file (`migrate` to a file, then `-incoming`) over a fresh overlay, or a measured cold boot if that fails. Then sync the guest clock (`execute date`/`time` from the runner) and check it.
   - **If the spike fails**, stop and hand the user the nested-virtualization steps:
     1. on the Proxmox host, check that `/sys/module/kvm_intel/parameters/nested` is `Y`;
     2. run `qm set <vmid> --cpu host`;
     3. fully stop and start the lab VM.

     Then rerun the spike with `-accel kvm`.
3. **One-time activation (user gate), on a persistent golden disk.**
   - Copy `base.qcow2` to `golden/activated.qcow2`. This is never an overlay, and `down` refuses to touch `golden/`.
   - Start the console container with `--log-driver none` and attach a terminal that is not logged.
   - The user types the `execute vm-license-options account-id`/`account-password` commands and `execute vm-license` themselves.
   - After the reboot:
     - check that `get system status` shows a valid license;
     - clear the FortiOS CLI history;
     - shut down cleanly;
     - grep the qcow2 for the password, which the user enters once at a non-echoing prompt that is held only in memory;
     - back up `activated.qcow2`.
   - Allow outbound access only during activation (slirp `restrict=off` for that boot only), and record which hosts the trial contacted.
   - **Recovery gate:** if the activated disk is lost, the user decommissions the old VM in FortiCloud Asset Management before reactivating.
4. **Golden configuration.**
   - Apply `base-config.txt` over SSH:
     - certificate gateway auth (`authmethod signature`);
     - two phase 1 interfaces on separate local ports or `network-id`s, one for an ECDSA P-256 gateway certificate and one for an RSA-2048 certificate issued through an intermediate CA, so three CERT payloads are sent;
     - `digital-signature-auth disable`;
     - `eap enable`, `nattraversal forced`, mode-cfg with one address pool, `ipv4-split-include` and a DNS server inside and outside the split range;
     - a loopback echo target and one policy.
   - The admin password is generated once, stored at mode 0600 in `target/interop-m4/golden/admin.secret` on the lab VM (never in the tree), and rotated whenever the golden disk is rebuilt. <!-- Red Team: credential handling -->
   - Re-measure the restore mechanism from step 2 on the activated disk, and verify that the license still shows valid after a restored boot.
5. **Per-run setup.**
   - Generate the run CA, the intermediate, both gateway certificates, and the EAP and RADIUS credentials under `target/interop-m4/<run>/` (mode 0700).
   - Sync the gateway clock before importing certificates.
   - Push the run material over SSH, and remove it at teardown.
   - Containers are labelled with the run and use a seccomp profile derived from `m3-seccomp.json`. Each syscall added for QEMU is listed with the reason, and nothing beyond what QEMU TCG needs is added.
6. **MFA backend.**
   - A FreeRADIUS container (GPL-2.0, test fixture only, never linked) on the run's network, used as the FortiGate's RADIUS server for two users.
   - **Case A:** the accepted MSCHAPv2 secret is the base password followed by a TOTP from a seed in the run directory. The server tries both the current and the previous 30 s window, because MSCHAPv2 hashes on the client and cannot be retried by the server. Prove whether FortiGate's EAP proxy relays this.
   - **Case B:** an Access-Accept delayed by 20 s, which simulates a push approval.
   - If case A cannot work through the EAP proxy, record that and keep case B. <!-- Red Team: TOTP window -->
7. **Oracle and latency gate.**
   - Before our client runs, a stock strongSwan 6.0.1 client container (from M3) completes IKEv2 + EAP-MSCHAPv2 against both gateway configurations through the published port.
   - From its `ike 4` log, the IKE_SA_INIT-to-first-IKE_AUTH-response latency must be p95 < 2.5 s over 5 runs. This is well under the client's fixed 5 s `FIRST_AUTH_WAIT`. If it isn't, switch to nested KVM. <!-- Red Team: TCG latency -->
   - Record the IKE_AUTH response size for each certificate chain. Over 1280 bytes for the RSA chain triggers phase 5's RFC 7383 step. <!-- Updated: Validation Session 1 - fragmentation -->
8. **Hygiene.**
   - `down` removes the run's containers, networks, overlays and pushed gateway objects. It runs `diagnose vpn ike gateway clear` between cases and at the end.
   - The host snapshot (`host-snapshot.sh`) and the VM's loaded kernel modules are compared before and after.
   - The leak check runs over the tree, over `docker logs` for the run's containers, and over the `target/interop-m4/<run>/` artifacts.

## Verification

- `run-m4.sh oracle` passes twice in a row from a clean state; the second run proves restore and license reuse. Both latency samples are recorded.
- `run-m4.sh down` leaves no labelled containers, networks or overlay files, `golden/` is untouched, and the snapshots match.

## Risk

- TCG may be too slow. The latency gate catches this, and the response is nested KVM, the user-approved route.
- The trial may re-validate against FortiCare on every boot. With `restrict=on`, that shows up as an invalid license after restore. Record it; the only remedy is allowing outbound access per boot, and that needs a user decision.
- Restore failures (QEMU mechanics) are handled separately from license refusal: the first falls back to a cold boot, the second is a stop condition.

## As run (2026-12-09)

The user provided the gateway, replacing the QEMU-in-Docker steps above: a FortiGate-VM running FortiOS 7.4.14 on a permanent-trial licence, reachable from the runner. Port 1 is on the LAN and port 2 is on an internal bridge with no hosts yet. The admin password stays outside the tree (`~/.local/state/vpn-client-rs/fortigate-lab/admin.secret`, mode 0600).

- **Licence limits found:** IKE and ESP proposals are DES only. The local-user EAP proxy fails to start its TLS context, so EAP goes to a RADIUS server. There is no SSL VPN daemon. The CA store refuses RSA CAs and intermediates.
- **Done instead:** `scripts/interop/m4-capture.sh`, a strongSwan oracle negotiating DES with FreeRADIUS behind the gateway. It covers nine cases, including a delayed RADIUS verdict and an RSA-4096 leaf with and without IKE fragmentation offered (no RSA chain could be built, so the oversized reply came from the leaf alone). Every case passed in one run. The gateway configuration was restored and diffed against its snapshot, the VM's IPsec modules were unchanged, and the leak check was clean. Findings are in ADR 0008's amendment.
- **Still blocked:** steps 7 (oracle latency through our client), the live smoke and phase 8 need a licence without the low-encryption limit. A manual spike before the script existed ran the oracle with kernel IPsec and loaded IPsec modules on the lab VM (`esp4`, `des_generic`, `xfrm_interface` and their dependencies). They are unused, but unloading them needs sudo on the VM. The script runs ESP in userspace and checks the modules.
