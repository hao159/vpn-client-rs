# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes, the latest 0.1 release only. The code is experimental. |
| Earlier commits | No |

Only the latest 0.1 release receives security fixes. Which cargo features carry an API promise is set out in [ADR 0009](docs/adr/0009-versioning-and-releases.md).

## Reporting a vulnerability

Report a vulnerability privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a vulnerability.

Include the affected release or commit, a description of the impact, and steps to reproduce. Never include private keys, preshared keys or other credentials in a report.

## Threat model

The assets, trust boundaries, mitigations and known limits are documented in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).
