---
phase: 5
title: "Documentation and stability"
status: completed
priority: P2
dependencies: [4]
---

# Phase 5: Documentation and stability

## Goal

A user of the library can tell which protocol carries IPv6, how to turn it on and what was tested.

## Steps

1. Amendments to ADR 0006 (OpenVPN follows the push) and ADR 0007 (IKEv2 asks only when told to), with the reasons.
2. Update `docs/guide/{profiles,library,troubleshooting}.md`, `PROTOCOL_MATRIX.md`, `SECURITY_MODEL.md`, `README.md` and the changelog. The known limit "carry only IPv4 inside the tunnel" then names L2TP and SSTP alone.
3. A live report under `docs/reports/`.
4. A soak with IPv6 sessions added to the present mix. Length: 24 hours before a release, not before the merge. Not run yet.

## Verification

Links resolve, the examples compile, and every claim names a test or a report.
