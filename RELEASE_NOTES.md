Simple Vault 1.4: a password manager and encrypted file vault that
works entirely on your computer. No account, no cloud service, no telemetry.

**Which file?** Take the one that starts `Simple-Vault_1.4.1_` for your system: `.AppImage`,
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

**1.4.1** updates the documentation only: the README is now a manual with pictures.

**New in 1.4:** the browser extension works like a browser's own password manager. Click a
login field and the logins saved for that site appear in a box under it; one click fills them in.
After you sign in with a new or changed password, the page offers to save it. While your vaults are
locked, the box offers to unlock: the app comes up for your password and goes away again.

Turn on Settings → *Start in the background when you log in* so the extension works without
opening the app. Closing the window now leaves your vaults unlocked until they lock after
inactivity, sleep or screen lock; a vault's Security settings can lock it on close as before.

**Using the extension already?** Press *Reload* for Simple Vault on your browser's extensions page
after updating, and turn off the browser's own offer to save passwords so you are asked once.

**Coming from 1.2.0 or earlier?** Install this version by hand once
(`sudo dnf install ./Simple-Vault_1.4.1_linux-x86_64.rpm`, or `sudo apt install ./….deb`): older
copies can't install packages themselves.

**Experimental:** sync to WebDAV or S3 (not tried with any hosted service), the browser
extension (Linux; tried in Chromium, and loaded in Brave's Flatpak, where it reached the app), and unlock with a security key or Windows Hello
(never used on real hardware).

**Not included:** drives on Windows and macOS, and fingerprint or face unlock on Linux and macOS.

Tested (automated) on Linux x86_64. Windows and macOS builds are unsigned, so your system will
warn about an unknown publisher, and they have not been run by a person. Linux on ARM, the Arch
package and the Flatpak are untested.
