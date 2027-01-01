# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.0-beta.4 | Yes, as a beta. It has not been independently audited. |
| 0.2.0-beta.1 to 0.2.0-beta.3 | Only by an update to the latest beta. |
| 0.1.x | Only by an update to the beta. It does not have the security fixes made since, which the [changelog](CHANGELOG.md) lists. |
| Earlier commits | No |

Security fixes go into the latest release, betas included. Which cargo features carry an API promise is set out in [ADR 0009](docs/adr/0009-versioning-and-releases.md).

## Reporting a vulnerability

Report a vulnerability privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a vulnerability.

Include the affected release or commit, a description of the impact, and steps to reproduce. Never include private keys, preshared keys or other credentials in a report.

## Threat model

The assets, trust boundaries, mitigations and known limits are documented in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).
