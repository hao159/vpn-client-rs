---
title: Planned L2TP/IPsec production I/O
date: 2026-12-21
summary: Six-phase --advice plan to move L2TP/IPsec from the 30 s lab path onto the M7 driver with stock xl2tpd/pppd interop
---

# Planned L2TP/IPsec production I/O

## What happened
- Merged PR #75 (macOS/Windows clients vs stock OpenVPN/strongSwan in a QEMU guest) and PR #76 (SSTP managed recovery vs stock SoftEther: reset and silent-path cases, 3/3 local plus hosted run 50726624287).
- Wrote plan `plans/261221-0455-l2tp-ipsec-production-io` with kongming advisory input.

## Findings
- L2TP today is lab-only: 30 s deadline (`control.rs` BUDGET), 1,024 packets (`ipv4.rs` MAX_PACKETS), fixed addresses, one caller rotation.
- Stock blockers: xl2tpd sends UDP checksum 0; pppd 2.5.2 increments the EAP-Success id and caps EAP-TLS at TLS 1.2 by default (source reading, to confirm in the spike).
- During PR #76 the first event check refused an inbound filter drop from the SoftEther hub; inbound drops are now allowed and counted.

## Decision
- Reuse the M7 IKEv2 driver with a transport-mode child; an L2TP/PPP session task sits above it.
- User approved: three L2TP-only tolerances (zero checksum, Success id +1 after mutual TLS, TLS 1.2), no MSCHAPv2, NAT fails closed, library + TOML only.

## Next steps
- Phase 1 spike in the guest, then ADR 0012.

> Historical work record — not durable authority. Prefer docs/specs/ADRs for current decisions.
