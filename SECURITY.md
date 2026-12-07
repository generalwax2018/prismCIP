# Security policy

PrismCIP holds compliance evidence for electric utilities, so security reports get priority.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it privately instead:

- Use GitHub's **Report a vulnerability** button on the repository's **Security** tab (private vulnerability
  reporting), or
- Email the maintainer through the address on the GitHub profile, with "PrismCIP security" in the subject.

Include what you found, how to reproduce it, the version or commit, and the impact you expect.

## What to expect

| Step | Target |
|---|---|
| Acknowledge the report | 3 business days |
| Confirm or rule out the issue | 10 business days |
| Fix released for high or critical issues | 30 days, sooner when it's being exploited |

You'll be credited in the release notes unless you'd rather not be. Please give us a reasonable chance to release a
fix before you disclose publicly.

## Supported versions

Only the latest release gets security fixes. Upgrades add tables and columns automatically and drop nothing (see
the README), so staying current is meant to be cheap.

## In scope

The application in this repository: authentication, sign-in throttling, two-step sign-in, SSO, roles and per-utility
data separation, the vendor portal and ingest API tokens, evidence handling, the hash-chained activity log, backups
and the syslog listener.

## Out of scope

- Deployments that ignore the README (no TLS, `PRISMCIP_HTTPS` off behind a proxy, the data folder exposed)
- Denial of service through sheer request volume
- Findings that need an already compromised admin account or host

## How releases are built

Releases are built by GitHub Actions from a tagged commit. Each release includes an SPDX software bill of materials
(SBOM) and a SHA-256 checksum file, and the container image is signed with keyless Sigstore (cosign) signing and
carries build provenance. See the README for how to verify them.
