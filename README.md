# Simple Vault

A local-first password manager and encrypted file vault for the desktop. No account, no cloud
service, no telemetry.

**Status: 0.x pre-release.** Simple Vault has **not** had an independent security audit. Keep
another copy of anything you cannot afford to lose.

## What works today

| | |
|---|---|
| Vaults | Several independent vaults; password, optional keyfile, recovery key (printable or as an encrypted copy); optional unlock through the system keyring; security profiles |
| Records | Logins, cards, identities, notes, SSH and API keys and more; custom fields, tags, history, attachments |
| Tools | Password generator, one-time codes (including from a QR image), search |
| Import | Bitwarden, KeePass and KeePassXC (`.kdbx`, CSV), 1Password (1PUX, CSV), LastPass, Dashlane, Chrome, Edge, Firefox, Apple Passwords, other CSV and JSON; preview and duplicate handling. Tested with sample files written for the tests, not with exports from every product |
| Export | Encrypted Simple Vault file, KeePass database, or plain JSON and CSV with a warning |
| Health | Weak, reused, duplicate, expired and overdue passwords; breach check only when you ask |
| Files | Encrypted import and export, folders, previews, versions, trash |
| Packages | Password-protected `.svpack` / `.svfile`, opened by Simple Vault or the free **Simple Vault Reader** |
| Command line | `simple-vault-cli` (in the portable archives): create, unlock, encrypt, package, verify, back up, restore, generate; passwords are prompted, never arguments |
| Desktop | Built-in help, system tray, notifications, optional system-wide quick-search shortcut (X11, Windows, macOS; not Wayland), “Encrypt with Simple Vault” file-manager menu (Linux tested by script; Windows **untested**; not on macOS) |
| Sync | **Experimental.** WebDAV or S3-compatible storage over HTTPS, encrypted before it leaves; tested only against a stand-in server, **not a real one**. A folder synced by another program also works |
| Backups | Full or incremental, scheduled, previewed and verified before restore |
| Locking | Idle, sleep, screen lock, minimize; clipboard clearing |
| Updates | Signed releases. The AppImage updates itself (checked from 0.1.0 to 0.1.1 as published, on Ubuntu 22.04); Windows and macOS installs are built to, **untested**; system packages only notify |

**Not there yet:** browser extensions, virtual drives, biometrics and security keys. See [ROADMAP.md](ROADMAP.md).

## Install

Download from [Releases](https://github.com/fleetwoodjohnr/simple-vault/releases).

| System | Files |
|---|---|
| Linux (x86_64, aarch64) | AppImage, `.deb`, `.rpm`, portable `.tar.gz`; Arch package and Flatpak bundle (x86_64) |
| Windows (x86_64, ARM64) | `-setup.exe`, `.msi` (x86_64), portable `.zip` |
| macOS (Intel and Apple silicon) | `.dmg` |

Automated end-to-end tests run on Linux x86_64 only: Fedora (development) and Ubuntu 22.04 (CI).
The published AppImage is also installed, used and updated on Ubuntu 22.04; on Fedora it
has only been checked to start. No other distribution has been tried. The Arch package and Flatpak bundle are best-effort and
untested. Windows and macOS builds are compiled and unit-tested by CI and have **never been run
by a person**. There are no code-signing certificates: Windows and macOS will warn that the
publisher is unknown.

### Verify a download

`SHA256SUMS` is signed with the release key:

```sh
sha256sum --check --ignore-missing SHA256SUMS
minisign -Vm SHA256SUMS -P "$(base64 -d src-tauri/update-keys/active.pub | tail -n 1)"
gh attestation verify <file> --repo fleetwoodjohnr/simple-vault
```

## Documentation

[Threat model](THREAT_MODEL.md) · [Cryptography](CRYPTOGRAPHY.md) · [Key management](KEY_MANAGEMENT.md) ·
[File formats](FILE_FORMAT.md) · [Architecture](ARCHITECTURE.md) · [Privacy](PRIVACY.md) ·
[Security policy](SECURITY.md) · [Building](BUILD.md) · [Contributing](CONTRIBUTING.md) ·
[Changelog](CHANGELOG.md)

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your choice.
