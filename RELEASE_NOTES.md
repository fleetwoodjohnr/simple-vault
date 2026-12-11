Simple Vault 1.2: a password manager and encrypted file vault that
works entirely on your computer. No account, no cloud service, no telemetry.

**Which file?** Take the one that starts `Simple-Vault_1.2.0_` for your system: `.AppImage`,
`.deb` or `.rpm` on Linux, `-setup.exe` or `.msi` on Windows, `.dmg` on macOS. Files starting
`Simple-Vault-Reader_` are the separate, smaller viewer for opening packages, and they are listed
first because of the alphabet.

**It has not had an independent security audit.** Keep another copy of anything you cannot
afford to lose, and keep your recovery key: without it or your password, nobody can open a
vault.

- Passwords, cards, identities, notes and keys, with a generator, one-time codes, imports from
  other password managers and health checks.
- Encrypted files and folders, password-protected packages that the free Simple Vault Reader
  opens, and backups that are verified before a restore.
- On Linux, a vault's files as a drive, read-only or allowing saves.
- Signed updates.

**New in 1.2:** the browser extension reaches browsers installed as Flatpak, such as Brave from
Flathub: the app places a small relay in the browser's own folder, and the extension names Brave
as Brave. The other Simple Suite apps (Docs, Cell, Viz, SimpleCAD, Budget, Pod, Share) can save a
file straight into a vault: it lands in Files, after the vault is unlocked if it is locked. A theme
button in the sidebar switches between light, dark and your system's theme.

**Experimental:** sync to WebDAV or S3 (not tried with any hosted service), the browser
extension (Linux; tried in Chromium, and its connection tested inside Brave's Flatpak), and unlock with a security key or Windows Hello
(never used on real hardware).

**Not included:** drives on Windows and macOS, and fingerprint or face unlock on Linux and macOS.

Tested (automated) on Linux x86_64. Windows and macOS builds are unsigned, so your system will
warn about an unknown publisher, and they have not been run by a person. Linux on ARM, the Arch
package and the Flatpak are untested.
