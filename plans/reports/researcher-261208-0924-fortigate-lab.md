# FortiGate test gateway for the M4 live interop test

Date: 2026-12-08. Planning input only. Nothing was installed, started or changed on any machine.

## Bottom line

The free FortiGate-VM permanent trial works for M4 only on FortiOS 8.0.1 or later. On 7.2, 7.4 and 7.6 (up to 7.6.6) and on 8.0.0, the trial is "low encryption only". In practice that means DES or NULL for IPsec, and DES-only TLS for SSL VPN. Our IKEv2 engine negotiates only AES-GCM (`crates/vpn-ipsec/src/proposal.rs`), and adding DES would break the no-custom-crypto, ring-only rule, so a pre-8.0.1 trial cannot interoperate at all. The admin guides for 8.0.1 and 8.0.2 drop the low-encryption line. That gives a free route for **Fortinet IPsec (IKEv2 + EAP), SAML over IPsec and email OTP**. It cannot cover **SSL VPN tunnel mode**, which Fortinet removed in 7.6.3 for every model.

SSL VPN tunnel mode therefore needs a full-encryption FortiOS at 7.6.2 or earlier, and that requires something paid or sales-granted (ranked below).

Running the VM under TCG on the lab VM is plausible but unproven. Nobody reports FortiGate booting under TCG, and EVE-NG and Fortinet guidance assume VT-x. The lab VM runs on **Proxmox**: its DMI reports QEMU/i440FX/SeaBIOS, the NIC is `ens18`, and the MAC prefix is `bc:24:11`, which is Proxmox's OUI. That makes turning on nested KVM a one-time, low-risk change on the user's side, and it is the dependable fallback.

## Lab VM facts checked today (read-only)

- CPU model "QEMU Virtual CPU version 2.5+", hypervisor KVM. Flags include `sse4_2 aes avx avx2 popcnt ssse3`. There is no `vmx` or `svm`.
- `/dev/net/tun` exists. Docker is 29.6.1 on cgroup v2 with seccomp.
- `qemu-system-x86` is not installed. The Ubuntu candidate is 6.2, which is too old for TCG AVX (see Q2). Use a newer QEMU inside the container instead.
- Outbound HTTPS works: `support.fortinet.com` answered 301. One-time FortiCare activation from the lab VM is therefore possible.

## Q1. Permanent trial license limits

These limits come verbatim from the "Permanent trial mode for FortiGate-VM" page in the 7.4.4, 7.6.4 and 8.0.2 admin guides. I checked the low-encryption line in each version's page with a script.

| Limit | 7.2.x / 7.4.x / 7.6.x (to 7.6.6) / 8.0.0 | 8.0.1, 8.0.2 |
|---|---|---|
| vCPU / RAM | 1 vCPU, 2 GB | same |
| Interfaces, firewall policies, routes | max 3 each | same |
| VDOMs | max 2 (root is admin type) | same |
| Encryption | "low encryption operation only, except for GUI management access and FortiManager communications" | line removed |
| FortiCare / FortiGuard support | none | none |
| Copies | one per FortiCare/FortiCloud account, bound to the VM instance | same |

What low encryption means in practice:

- The LENC doc says LENC units use "only 56-bit DES" for SSL VPN and IPsec and cannot use 3DES or AES.
- A June 2026 forum report from a 7.x trial shows phase-2 proposals limited to `null-*` and `des-*`.
- A Fortinet staff answer says SSL VPN is "not possible" on the trial while IPsec with DES is.

Feature by feature, for our client:

- **SSL VPN tunnel mode.** Not usable on any trial. It is LENC before 8.0.1 and was removed in 7.6.3 and later. VMs were not affected by the 7.6.0 removal on 2 GB hardware models (KB 316652), but on a VM that only matters with a full license.
- **IPsec dial-up IKEv2 + EAP.** Supported in FortiOS, but on a pre-8.0.1 trial it only negotiates DES or NULL, so it is unusable for us. On 8.0.1 and later it should work with AES-GCM. This is documented but [UNVERIFIED empirically]. One 8.0.1 trial user shows "Security Level: High", which may not refer to crypto.
- **SAML.** The FortiGate acts as SAML SP for dial-up IKEv2. That needs FortiClient 7.2.4 or later; external-browser SAML needs FortiOS 7.6.1 or later, and the SP can listen on `ike-tcp-port`. After SAML, the client authenticates by EAP-MSCHAPv2 against the EAP proxy (Fortinet KB). Nothing says SAML is license-gated. [UNVERIFIED] on the trial.
- **FortiToken Mobile.** The two free tokens need a registered, licensed unit with access to the FortiToken servers. The trial has no FortiGuard, so they are probably unavailable. [UNVERIFIED]. They are also unsuitable for automation anyway (Q5).

How to get the image and license:

1. Create a free FortiCloud account.
2. Download the FGVM64 KVM "New deployment" package from support.fortinet.com. It contains `fortios.qcow2`. Containerlab documents this as possible with a free account.
3. Activate the trial at the console with `execute vm-license-options account-id …`, then `account-password …`, then `execute vm-license`. The VM reboots afterwards.

The trial cannot be re-used on a new instance: uploading the old license file "will not create a valid license". Re-requesting fails with "Forticare response error 61" until the old VM is decommissioned in Asset Management. The lab must therefore activate once and keep that disk as the golden image.

License terms: I found no EULA clause about automated testing either way. [UNVERIFIED] The user should read the FortiCloud trial and EULA text at download. The image and license must not be redistributed, which rules out pushing the image to a registry. Build it locally and keep it under `target/`.

## Q2. FortiGate-VM under QEMU TCG in Docker

**Boot under TCG: [UNVERIFIED], with no positive report found.**

- Fortinet's EVE-NG tip says the FortiGate "will not start" without VT-x/EPT, but EVE-NG launches with KVM acceleration, so that statement does not prove TCG fails.
- A forum post claims FortiOS 7.6 depends more on "KVM-level hardware flags". It is anecdotal and names no specific flag.

**CPU features.** No Fortinet document names an ISA floor. [UNVERIFIED] TCG's `-cpu max` provides SSE4.2, AES-NI and POPCNT. AVX, AVX2, FMA3 and VAES arrived in TCG only with QEMU 7.2 (QEMU 7.2.0 release notes), with a decoder fix backported to 7.2 stable. So the container needs QEMU 7.2 or later; the host's 6.2 is not enough.

**Size and speed.**

- Use 1 vCPU and 2048 MB RAM, matching the trial cap. A forum post says 7.6.6 refuses to run below 2 GB. Fortinet recommends 4 GB, but the trial does not allow it.
- Boot takes about 2 minutes under KVM in containerlab. Under TCG, expect a slowdown of roughly 5–20× [UNVERIFIED estimate].
- To avoid paying the boot cost every run, boot once, run `savevm booted`, and start later runs with `-loadvm booted` on a qcow2 overlay.

**Packaging.** Follow the vrnetlab/containerlab pattern of QEMU inside a container:

- Use a Debian trixie-based image with QEMU 7.2 or later.
- Run `-accel tcg -cpu max -smp 1 -m 2048`, with a virtio disk that is a per-run overlay on the golden qcow2.
- Pin `-uuid` and the SMBIOS serial, because the trial is bound to the VM instance. Whether it re-checks on boot is [UNVERIFIED].
- Networking: user-mode slirp `-netdev user,hostfwd=udp::500-:500,hostfwd=udp::4500-:4500,hostfwd=tcp::443-:443,hostfwd=tcp::22-:22`, published with `docker -p`. This needs no `/dev/kvm`, no NET_ADMIN, and no host route changes, so it matches the M3 conventions.
- Slirp cannot carry ESP (IP protocol 50). The FortiGate phase 1 must use `set nattraversal forced`, which keeps ESP-in-UDP on 4500. Our M3 client already does that.
- The FortiGate will see the client as `10.0.2.2` behind NAT. That is harmless for an echo test.

**Day-0 configuration.**

- FortiGate-VM supports an OpenStack-style config drive: an ISO labelled `config-2` containing `openstack/latest/user_data`, plus optional license content. This is documented in the ESXi guide and stated for KVM. Debug it with `diagnose debug cloud-init show`.
- The config drive does not help with the trial, because the trial license comes from FortiCare, not from a file.
- Simplest flow:
  1. Boot the golden image once.
  2. Activate the trial.
  3. Apply the base config over SSH (CLI script) and save it.
  4. Per run, push only run-specific secrets over SSH or the REST API from `target/interop-m4/<run>/`.

**Budget.** Phase 1 and phase 2, one dial-up policy and a loopback or echo target fit within 3 interfaces, 3 policies and 3 routes.

## Q3. FortiOS version to target

- **SSL VPN tunnel mode** exists only up to **7.6.2**. In 7.6.3 and later it is removed from all models, and its config is dropped on upgrade (Fortinet KB 359125 and 7.6.5 admin guide). Web mode lives on as "Agentless VPN", which is not useful for us.
  - Target **7.4.x**, the long-lived branch, for the SSL VPN legacy profile. 7.6.0–7.6.2 also works but is a dead-end branch.
  - Tunnel mode needs a full-encryption license (see the routes).
- **IPsec, SAML and MFA**: target **8.0.x (8.0.2 or later)**. It is the only free option with strong crypto, and the current GA is 8.0.3 per the AWS listing. FortiOS 7.6.x is the field-common branch, but on the trial it is LENC.
- **Image availability.** The support portal lists older builds per branch. Whether a free account can download 7.4.x KVM images is [UNVERIFIED]. The AWS PAYG listing offers **only 8.0.3**.

## Q4. Alternatives to TCG

1. **Nested KVM on the Proxmox host.** The user would:
   - check `cat /sys/module/kvm_intel/parameters/nested` (`kvm_amd` on AMD), which is Y by default on modern kernels;
   - if it reads N, add `options kvm-intel nested=Y` under `/etc/modprobe.d/` and reboot or reload the module;
   - run `qm set <vmid> --cpu host` (or add `+vmx`);
   - stop and start the lab VM. A guest reboot is not enough.

   Cost is zero and the change is reversible. Side effect: `--cpu host` pins the VM to that CPU family, which matters for live migration. Source: Proxmox wiki "Nested Virtualization"; Red Hat and Ubuntu docs agree.
2. **Cloud PAYG.**
   - AWS: the "FortiGate VM NGFW" PAYG listing has a **30-day free software trial**, then for example t2.small at $0.36/h or c6in.xlarge at $1.02/h, plus EC2 charges. Only 8.0.3 is offered.
   - Azure lists 1 vCPU at $0.36/h and 2 vCPU at $0.88/h. GCP charges $0.88/h for 2–3 vCPU.
   - PAYG has full encryption but no SSL VPN tunnel mode on 8.0.3. Downgrading a PAYG instance to 7.4 is [UNVERIFIED].
   - Needs a cloud account, a public IP, and a security group allowing UDP 500/4500 and TCP 443.
3. **Public demo gateways.** fortidemo-style GUI demos exist. I found no public SSL VPN or IPsec test endpoint and expect none. [UNVERIFIED] FortiGate Cloud is a management service, not a VPN endpoint.
4. **Hardware.** An FG-40F costs about $304–$534 hardware-only. Prices vary by reseller and none are dated 2026 (CDW, SHI, Newegg).
   - The 40F has full encryption.
   - It has SSL VPN in 7.4 and earlier, and lost it in 7.6.0 and later. Fortinet says it does not expect future 7.2 or 7.4 releases to remove it.
   - 50G, 70G and 90G lose SSL VPN from 7.4.8 and 7.2.12, so avoid them. A 70F or 80F keeps tunnel mode up to 7.6.2.
   - Firmware downloads may require registration or a support contract. [UNVERIFIED]
5. **Full evaluation license from Fortinet sales or a partner** for FortiGate-VM, typically time-limited and full-encryption. [UNVERIFIED] It would run in the same container on 7.4.x and with more vCPUs.

## Q5. SAML IdP and MFA in the lab

**IdP options**

- **Keycloak** (Apache-2.0, active) is the preferred IdP. It is a standard SAML IdP with built-in TOTP MFA, about 1 GB RAM, and an official Docker image.
- **SimpleSAMLphp** (LGPL-2.1, active) is the lighter fallback. Its `exampleauth` module provides static users. LGPL is fine because it is only a test fixture and is not linked into our code.
- **FortiGate SP settings.** Set `entity-id` and `idp-entity-id` to match exactly; most SAML failures come from this mismatch (Fortinet troubleshooting KB 199784). The SP URL pattern is `https://<fgt>:<port>/remote/saml/...`.
- **Driving SAML non-interactively.** The test supplies an `interactive_auth` callback that acts as a scripted browser:
  1. Follow the redirect to the IdP.
  2. Post the login form, and with Keycloak OTP add the current TOTP code computed from a seeded secret in the run directory.
  3. Post the `SAMLResponse` to the FortiGate ACS.
  4. Capture the token or cookie the client needs.

  This is the "headless browser via HTTP client" pattern. The exact FortiClient IPsec SAML exchange is undocumented and is M4 protocol work. [UNVERIFIED]

**MFA without purchased tokens**

- **Email OTP.**
  - Configure `config system email-server` to point at a **mailpit** container (MIT, active), on SMTP 1025 with no authentication.
  - On the local user, set `two-factor email` and `email-to`; this is CLI-only.
  - Raise the email token expiry and remote-auth timeout to about 300 s, per the Fortinet KB.
  - The test reads the code through mailpit's REST API. The exact endpoint should be checked against the mailpit docs. [UNVERIFIED]
  - **MailHog** is described as unmaintained by mailpit's README and others; its last repository push was in Feb 2024. Avoid it.
- **Caveat on IKEv2 EAP.** Email 2FA is documented for SSL VPN. For IKEv2 EAP (MSCHAPv2), a token challenge has no in-band slot. Whether FortiOS supports email 2FA on IKEv2 dial-up, or only through SAML or EAP-TTLS, is [UNVERIFIED]. Plan MFA for IPsec through IdP TOTP inside SAML.
- **FortiToken Mobile.** Provisioning delivers the seed encrypted to the app through Fortinet servers, so a test cannot compute codes without reverse-engineering the app. It also needs a licensed unit. Not recommended.

## Trade-off matrix

| Route | IPsec IKEv2+EAP | SAML/MFA | SSL VPN tunnel | Cost | Setup risk | Fits M1–M3 conventions |
|---|---|---|---|---|---|---|
| A. 8.0.x trial, QEMU TCG in Docker, lab VM | yes (documented) | yes | no | $0 | high (TCG unproven) | yes |
| B. Same as A with nested KVM on Proxmox | yes | yes | no | $0 | low | yes |
| C. Sales full eval license, 7.4.x VM on lab VM (B's container) | yes | yes | yes | $0, time-limited | medium (depends on sales) | yes |
| D. FG-40F hardware on 7.4.x | yes | yes | yes | ~$300–550 one-off | medium (firmware entitlement, lab port) | partial (outside Docker, no run labels) |
| E. AWS PAYG 8.0.3 | yes | yes | no | free for 30 days, then ~$0.36/h + EC2 | low | weak (public internet, cloud account) |

## Ranked recommendation

1. **Route B/A for IPsec, SAML and MFA.** Build a QEMU-in-Docker fixture with FortiOS 8.0.2 or later on the trial license, plus Keycloak and mailpit containers.
   - Try TCG first as a bounded spike. Pass criteria: the VM boots, `get system status` shows a valid license, and phase 1 with AES-GCM is accepted.
   - If the spike fails, switch to nested KVM.
   - User prerequisites:
     - (a) a free FortiCloud account, with its credentials used once, interactively or from an untracked env file;
     - (b) the 8.0.x KVM qcow2 downloaded by the user;
     - (c) if TCG fails, Proxmox host access to enable nested KVM and `--cpu host` on the lab VM, plus a VM stop/start;
     - (d) acceptance that the activated golden disk lives on the lab VM under `target/interop-m4/golden/` and is never committed.
2. **Route C for SSL VPN tunnel mode.** Ask Fortinet sales or a partner for a full-encryption FortiGate-VM evaluation license and run 7.4.x in the same fixture.
   - User prerequisites: a sales contact and the 7.4.x KVM image, plus nested KVM, because a full license allows 2+ vCPUs and TCG would be slow.
3. **Route D if C is refused.** Buy a used or new FG-40F (or 70F/80F) and keep it on 7.4.x.
   - User prerequisites: about $300–550, a physical port on the lab network, device registration for firmware, and a client-side route to it that does not touch the host's routes.
4. **Route E only as a short-term unblocker.** IPsec only: PAYG 8.0.3 within the 30-day free software trial. It adds a cloud account and internet exposure for no coverage beyond B.
5. **If neither C nor D is approved,** record SSL VPN tunnel mode as blocked under the ROADMAP M4 exit clause, because no full-encryption gateway at 7.6.2 or earlier is available. Do not fake it with a mock gateway.

## Limitations of this research

- Nothing was run. The TCG boot, the strong crypto on the 8.0.x trial, and the SAML-over-IPsec wire flow are all unproven until the spike.
- Fortinet docs pages were read through scripted HTML extraction. Community KBs are user-reported unless authored by Fortinet staff.
- Prices come from marketplace and reseller snippets and change often.
- I did not read the Fortinet EULA or the FortiCloud trial terms.

## Unresolved questions

1. Does the 8.0.1+ trial really negotiate AES-GCM IKE/ESP and modern TLS? The docs dropped the LENC line, but no release note states the change.
2. Does FortiOS 8.0.x boot under QEMU TCG `-cpu max` (QEMU 7.2 or later), and how long does it take?
3. Is the trial license re-validated against the VM UUID or FortiCare on every boot? This decides whether overlays plus a pinned `-uuid` are enough.
4. Can a free FortiCloud account download 7.4.x and 8.0.x KVM images, or is a registered product or contract needed?
5. Will Fortinet sales grant a full-encryption VM evaluation license for open-source interop testing, and for how long?
6. Is email 2FA available for IKEv2 dial-up (EAP) on 8.0.x, or only through SAML?
7. Do the Fortinet EULA or trial terms restrict automated or CI use of the trial VM?
8. Does the user have admin access to the Proxmox host to enable nested virtualization?

## Sources

- Permanent trial mode, admin guides: [7.4.4](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/441460/permanent-trial-mode-for-fortigate-vm), [7.6.4](https://docs.fortinet.com/document/fortigate/7.6.4/administration-guide/441460/permanent-trial-mode-for-fortigate-vm), [8.0.2](https://docs.fortinet.com/document/fortigate/8.0.2/administration-guide/441460/permanent-trial-mode-for-fortigate-vm), [7.2.1 new features](https://docs.fortinet.com/document/fortigate/7.2.0/new-features/7398/permanent-trial-mode-for-fortigate-vm-7-2-1)
- [Low encryption models (7.4.4)](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/721455), [LENC FAQ](https://community.fortinet.com/t5/FortiCache/Technical-Tip-Low-Encryption-LENC-device-FAQ/ta-p/190323), [LENC IPsec KB](https://community.fortinet.com/fortigate-3/troubleshooting-tip-unable-to-select-high-encryption-options-such-as-3des-or-aes-when-configuring-the-ipsec-tunnel-187074)
- [Trial IPsec limited to DES/NULL (forum, 2026-06)](https://community.fortinet.com/support-forum-92/fortigate-site-2-site-ipsec-vpn-confiuration-with-cisco-router-don-t-waste-time-if-you-are-using-trail-license-228210), [SSL VPN on eval (forum)](https://community.fortinet.com/t5/Support-Forum/Evaluation-Licence-VPN-SSL/td-p/297648), [8.0.1 trial report](https://community.fortinet.com/support-forum-92/fortigate-vm-v8-0-1-trial-license-activates-successfully-but-gui-immediately-logs-out-hyper-v-230294)
- [Re-requesting a lost evaluation license](https://community.fortinet.com/fortigate-3/technical-tip-requesting-a-new-fortigate-evaluation-license-after-previous-evaluation-vm-is-lost-192544)
- [SSL VPN support per model](https://community.fortinet.com/t5/FortiGate/Technical-Tip-SSL-VPN-support-on-FortiGate-models/ta-p/359125), [Changes from 7.6.3](https://community.fortinet.com/fortigate-3/technical-tip-changes-on-ssl-vpn-modes-starting-from-v7-6-3-204117), [SSL VPN tunnel mode replaced (7.6.5)](https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/155142), [2 GB RAM models, VMs unaffected](https://community.fortinet.com/t5/FortiGate/Technical-Tip-FortiGate-with-2-GB-RAM-or-less-no-longer-supports/ta-p/316652)
- [SAML for dial-up IPsec](https://docs.fortinet.com/document/fortigate/latest/administration-guide/951346/saml-based-authentication-for-forticlient-remote-access-dialup-ipsec-vpn-clients), [IKEv2 EAP operation](https://community.fortinet.com/t5/FortiGate/Technical-Tip-FortiOS-IKEv2-EAP-user-authentication-operation/ta-p/418199), [SAML troubleshooting](https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-Common-problems-and-causes-when-using-SAML/ta-p/199784)
- [Email 2FA](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Email-Two-Factor-Authentication-on-FortiGate/ta-p/194890), [Free FortiToken Mobile](https://docs.fortinet.com/document/fortigate/6.2.5/cookbook/877068), [FTM free tokens on VMs (forum)](https://community.fortinet.com/t5/Support-Forum/Unable-to-Get-FortiTokenMobile-free-trial-tokens/td-p/249406)
- [Config drive (ESXi guide 7.4)](https://docs.fortinet.com/document/fortigate-private-cloud/7.4.0/vmware-esxi-administration-guide/57151), [KVM deployment package](https://docs.fortinet.com/document/fortigate-private-cloud/7.2.0/kvm-administration-guide/42217), [containerlab fortinet_fortigate](https://containerlab.dev/manual/kinds/fortinet_fortigate/), [EVE-NG VT-x note](https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-install-FortiGate-KVM-in-EVE-NG/ta-p/329180), [7.6 on EVE-NG thread](https://community.fortinet.com/t5/Support-Forum/New-FortiOS-on-EVE-NG/m-p/422620)
- [QEMU 7.2.0 release (TCG AVX/AVX2)](https://www.qemu.org/2022/12/14/qemu-7-2-0/), [Proxmox nested virtualization](https://pve.proxmox.com/wiki/Nested_Virtualization)
- [AWS FortiGate PAYG listing](https://aws.amazon.com/marketplace/pp/prodview-wory773oau6wq), [Azure listing](https://marketplace.microsoft.com/en-us/product/fortinet.fortinet-fortigate?tab=overview), [GCP listing](https://console.cloud.google.com/marketplace/product/fortigcp-project-001/fortigate-payg)
- FG-40F prices: [CDW](https://cdw.com/product/fortinet-fortigate-40f-security-appliance/5973095), [SHI](https://www.shi.com/product/47302728/Fortinet-FortiGate-40F)
- Licenses via the GitHub API: [mailpit (MIT)](https://github.com/axllent/mailpit), [Keycloak (Apache-2.0)](https://github.com/keycloak/keycloak), [SimpleSAMLphp (LGPL-2.1)](https://github.com/simplesamlphp/simplesamlphp)
