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

## What has been tested

All of it by the project itself, mostly on Linux x86_64.

- Known-answer tests for the ciphers, key derivation and one-time codes; tamper, truncation,
  reordering and wrong-key tests for every encrypted format.
- Hostile packages (traversal, planted links, false sizes), killed writers, damaged snapshots,
  tampered updates and a tampering sync server.
- Seeded random damage to headers, packages and import files in every test run; coverage-guided
  fuzz targets for the parsers in `fuzz/` (`cargo +nightly fuzz run header`, also `import`,
  `package`, `address`), run by hand and only briefly so far.
- The real application driven end to end on Linux, including a lock while a drive is open and
  100 files saved into a drive in a row.
- Sync over WebDAV and S3 against rclone 1.71 servers on the same computer
  (`scripts/sync-servers.sh`, run by hand).
- Saving into a drive: a busy or unreachable vault, a lock part way through a write, the memory
  limits, and the released AppImage saving files that read back unchanged.
- A 4 GiB file encrypted and decrypted unchanged, with memory use set by the key-derivation
  setting (about 260 MiB on *Strong*), not by the file's size. One 4-core computer; no other
  hardware has been measured.

## Not verified

- No independent security review.
- Windows and macOS: compiled and unit-tested by CI, never run by a person. Windows Hello has
  never run on a computer that has it.
- Security keys: never used with a real one.
- Sync: no hosted service (Nextcloud, AWS and so on), and never over a real network.
- Browser extension: only loaded unpacked in Chromium on Linux. Not tried in Chrome, Edge or
  Firefox, or on Windows or macOS.
- Imports: only sample files written for the tests, not exports from each product.
- Drives: only ordinary file operations, not particular editors or file managers.
- Linux on ARM, the Arch package and the Flatpak.

## Release signing

Releases are built by GitHub Actions with build provenance and then signed with a key that is
kept off GitHub. The app accepts updates only when the release information and the downloaded
file are both signed by a key built into it. A spare public key is built in so that the active
one can be replaced. If the signing computer were compromised, that protection would be lost.
