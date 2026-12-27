Simple Vault 1.5: a password manager and encrypted file vault that
works entirely on your computer. No account, no cloud service, no telemetry.

**Which file?** Take the one that starts `Simple-Vault_1.5.2_` for your system: `.AppImage`,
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

**New in 1.5.2: security fixes.** Please update. They come from a review of the source; none is
known to have been used.

- Linux: a browser installed as a Flatpak, if taken over, could use Simple Vault to get out of its
  sandbox.
- The browser extension offers and fills nothing on pages that their own site has marked as
  untrusted.
- If a vault asks for the password before showing secrets, that can no longer be got around, and it
  now covers files as well: previews, exports, attachments and packages.
- Wrong passwords in *confirm your password* prompts are slowed down, every lock closes an open
  package, and a hostile KeePass file cannot stop the app before its password is checked.

**New in 1.5.1:**

- Linux: the Open, Save and folder dialogs are now your desktop's own, so they follow the file
  manager you chose, such as Simple Files 0.2. They need `xdg-desktop-portal`, which nearly every
  desktop has; without it, `zenity` is used if installed.

**New in 1.5:**

- The browser extension now connects on Windows and macOS as well as Linux, in Chrome, Chromium,
  Brave, Edge and Firefox. Safari is not supported.
- Firefox keeps the extension: download `simple-vault.xpi` below, open `about:addons`, press the
  gear button and choose *Install Add-on From File*. Mozilla has signed it, and it updates itself.
  Firefox 142 or later.
- You can instead have Mozilla sign your own copy, under your own account: Settings → *Browser
  extension* → *Sign your own Firefox extension*.
- *Start in the background when you log in* is offered on Windows and macOS too.

**Using the extension already?** Press *Reload* for Simple Vault on your browser's extensions page
after updating.

**Coming from 1.2.0 or earlier?** Install this version by hand once
(`sudo dnf install ./Simple-Vault_1.5.2_linux-x86_64.rpm`, or `sudo apt install ./….deb`): older
copies can't install packages themselves.

**Experimental:** sync to WebDAV or S3 (not tried with any hosted service), the browser
extension (tried on Linux in Chromium and Firefox; never used by a person on Windows or macOS), and unlock with a security key or Windows Hello
(never used on real hardware).

**Not included:** drives on Windows and macOS, and fingerprint or face unlock on Linux and macOS.

Tested (automated) on Linux x86_64. Windows and macOS builds are unsigned, so your system will
warn about an unknown publisher, and they have not been run by a person. Linux on ARM, the Arch
package and the Flatpak are untested.
