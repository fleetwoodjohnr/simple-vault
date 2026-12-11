# Security policy

Simple Vault has **not** had an independent security audit. [THREAT_MODEL.md](THREAT_MODEL.md)
says what it defends against and what it does not.

## Reporting a vulnerability

Please report privately through
[GitHub security advisories](https://github.com/fleetwoodjohnr/simple-vault/security/advisories/new),
not in a public issue. Include the version, system, and steps to reproduce. Do not include real
passwords or vaults.

This is a volunteer project with no response-time guarantee. Fixes are released as new versions
and described in the advisory and the changelog.

Only the latest release is supported.

## Release signing

Releases are built by GitHub Actions with build provenance and then signed with a key that is
kept off GitHub. The app accepts updates only when the release information and the downloaded
file are both signed by a key built into it. A spare public key is built in so that the active
one can be replaced. If the signing computer were compromised, that protection would be lost.
