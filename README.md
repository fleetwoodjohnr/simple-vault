# Simple Vault

A local-first password manager and encrypted file vault for the desktop. No account, no cloud
service, no telemetry.

**Status: 1.0.** Simple Vault has **not** had an independent security audit. Keep another copy
of anything you cannot afford to lose. Parts marked *experimental* below are less proven than
the rest.

![The record list and an open login](docs/screenshots/records.png)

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
| Sync | **Experimental.** WebDAV or S3-compatible storage over HTTPS, encrypted before it leaves; tested against rclone’s WebDAV and S3 servers on one computer, **not against any hosted service**. A folder synced by another program also works |
| Security keys | **Experimental, never used with a real key.** A FIDO2 key with a PIN (`hmac-secret`) as an extra way to unlock; the master password keeps working. Linux only, not in the Flatpak |
| Browser extension | **Experimental.** Saved logins offered under the login field and filled with a click, an offer to save new and changed passwords after you sign in, one-time codes, new passwords, warnings on lookalike sites. The app can start in the background when you log in, so the extension works with its window closed. Chrome, Chromium, Brave, Edge and Firefox on Linux, Windows and macOS; not Safari. Tried unpacked in Chromium on Linux only: the other browsers, and Windows and macOS, have not been tried by a person. Browsers installed as Flatpak (Brave, Chrome, Chromium, Edge, Firefox) are served through a small relay program the app places in the browser's own data folder; in Brave's Flatpak the extension has been loaded from the folder the app prepares and has reached the app through the relay (headless, not yet paired by a person). Chromium installed as Snap cannot use it. Not in any extension store |
| Drive | Show a vault’s files as a drive in your file manager, read-only or allowing saves of up to 256 MB a file (Linux with `fuse3`; not in the Flatpak). Closed by lock, sleep and screen lock; locking discards unsaved changes. Tried with ordinary file operations, **not with particular editors**; some editors’ backup-style saving leaves a file’s earlier versions in the Trash |
| Windows Hello | **Experimental, never run on a computer with Hello.** An extra way to unlock on that computer; the master password keeps working. Windows only |
| Backups | Full or incremental, scheduled, previewed and verified before restore |
| Locking | Idle, sleep, screen lock, minimize; clipboard clearing |
| Updates | Signed releases. The AppImage updates itself (checked with published releases from 0.1.0 onward, on Ubuntu 22.04). The .deb and .rpm packages update themselves from 1.3.0: the app downloads and checks the new package, then your package manager installs it after asking for your password (dnf, zypper, yum or apt-get, through pkexec). Windows and macOS installs are built to, **untested** |

**Not there yet:** drives on Windows and macOS, biometrics on Linux and macOS, and requiring a security key in addition to the
password. See [ROADMAP.md](ROADMAP.md).

## Install

Download from [Releases](https://github.com/fleetwoodjohnr/simple-vault/releases). Take the
file whose name starts `Simple-Vault_` (not `Simple-Vault-Reader_`, the separate viewer for
opening packages, which the list shows first).

| System | Files |
|---|---|
| Linux (x86_64, aarch64) | AppImage, `.deb`, `.rpm`, portable `.tar.gz`; Arch package and Flatpak bundle (x86_64) |
| Windows (x86_64, ARM64) | `-setup.exe`, `.msi` (x86_64), portable `.zip` |
| macOS (Intel and Apple silicon) | `.dmg` |

Automated end-to-end tests run on Linux x86_64 only: Fedora (development) and Ubuntu 22.04 (CI).
The published AppImage is also installed, used and updated on Ubuntu 22.04; on Fedora it
has only been checked to start. The published `.deb` and `.rpm` packages are installed, and the
program started without a window, on Ubuntu 22.04 and 24.04, Debian 13 and Fedora 43. The Arch
package and Flatpak bundle are best-effort and untested. Windows and macOS builds are compiled and unit-tested by CI and have **never been run
by a person**. There are no code-signing certificates: Windows and macOS will warn that the
publisher is unknown.

### Browser extension

1. In Simple Vault turn on Settings → *Browser integration*. The app tells each browser it finds
   how to reach it, and puts a copy of the extension where that browser can load it (for a Flatpak
   browser, inside that browser's own folder) and keeps it up to date.
2. Follow the steps the same page shows for your browser.
   - **Chrome, Chromium, Brave, Edge:** open the extensions page, turn on developer mode, choose
     *Load unpacked* and pick the folder shown (the page copies it for you). The folder is hidden:
     in the picker press Ctrl+L (Linux) or Cmd+Shift+G (macOS), or paste it into the *Folder* box
     (Windows).
   - **Firefox:** download `simple-vault.xpi` from the latest release, open `about:addons`, press
     the gear button and choose *Install Add-on From File*. Mozilla has signed it, so Firefox keeps
     it and updates it. You can instead have Mozilla sign your own copy, under your own account,
     with *Sign your own Firefox extension* on the same page; that copy does not update itself.
   - **Safari:** not supported.
3. Click the Simple Vault button in the browser's toolbar, press *Connect*, and allow it in the app
   if the two codes match.
4. So that it works with the window closed: Settings → *Start in the background when you log in*.

`Simple-Vault-extension_<version>.zip` on the release page is the same extension, for loading by hand.

Click a login field and the logins saved for that site appear in a box under it; clicking one
fills it in. Nothing is filled by itself. After you sign in with a new or changed password, a card
in the page's corner offers to save it; not when the page asks for the password again, as after a
wrong one. Only the page's own fields are filled, never fields inside
frames. While your vaults are locked, the box offers *Unlock Simple Vault*: unlock in the window
that comes up, and it goes away again.

Closing the window leaves Simple Vault running in the background, and your vaults stay unlocked
until they lock after inactivity, sleep or screen lock. A vault's Security settings can also lock
it when the window closes. Without a tray icon (GNOME shows one only with the AppIndicator
extension), open Simple Vault from the app menu to get the window back.

After an update, press *Reload* for Simple Vault on the browser's extensions page: browsers don't
reload an unpacked extension by themselves. Turn off the browser's own offer to save passwords
(in Brave: `brave://settings/passwords`) so that you are asked once, not twice.

### Verify a download

`SHA256SUMS` is signed with the release key:

```sh
sha256sum --check --ignore-missing SHA256SUMS
minisign -Vm SHA256SUMS -P "$(base64 -d src-tauri/update-keys/active.pub | tail -n 1)"
gh attestation verify <file> --repo fleetwoodjohnr/simple-vault
```

## Using Simple Vault

The app has this guide built in: press the help button on any page.

### Your first vault

![The welcome screen](docs/screenshots/welcome.png)

A vault is an encrypted folder on your computer. Choose a long master password you do not use
anywhere else (and optionally a keyfile): **nobody can reset it**. Then, in the short setup, choose
a folder for daily backups and how soon the vault locks when you are away. Print or save the
**recovery key** and keep it away from the computer; it is the only other way in.

### Passwords and records

* **New** (`Ctrl+N`) makes a record. A new login starts with a generated password, so a title, a
  username and `Ctrl+Enter` are enough.
* Select a record and press `Ctrl+C` to copy its password, or `Ctrl+Shift+C` for its username.
  The clipboard is cleared after the time set in Settings.
* For one-time codes, paste the setup key or `otpauth://` address into a one-time code field, or
  read it from a picture of the QR code.
* Deleted records go to Trash until you empty it; replaced passwords stay in the record's history.

![The password generator](docs/screenshots/generator.png)

### Moving from another password manager

Export from your old one, then use **Import**: a preview shows what will be added and which records
you already have. Most exports are not encrypted, so delete the file afterwards.

![Importing](docs/screenshots/import.png)

### Files and folders

Added files are copied into the vault and encrypted; your originals stay where they are. Previews
are decrypted in memory. Exporting writes ordinary, unencrypted files. On Linux, **Open as a
drive** shows the vault in your file manager.

### Sending something encrypted

A package (`.svpack`, or `.svfile` for one file) is a password-protected copy you can send. The
recipient opens it with Simple Vault or the free **Simple Vault Reader**; send the password by a
different route.

![Making an encrypted package](docs/screenshots/encrypt.png)

![Simple Vault Reader opening a package](docs/screenshots/reader.png)

### Health, backups and security

The dashboard shows what is in the vault and what needs attention. The **Security Center** lists
weak, reused, duplicate, expired and overdue passwords, and checks for breaches only when you ask. Back up to another drive from **Vaults** or the **Security
Center**; a restore always makes a new folder and checks everything first.

![The dashboard](docs/screenshots/dashboard.png)

![Security Center](docs/screenshots/security.png)

### Locking and settings

Vaults lock after inactivity, sleep and screen lock. Settings has the theme and accent colour,
clipboard clearing, browser integration and starting in the background.

![Settings, dark theme](docs/screenshots/settings.png)

## Troubleshooting

| Problem | What to do |
|---|---|
| Forgotten master password | Use the recovery key (*Use the recovery key instead* on the lock screen). Without either, the data cannot be recovered by anyone |
| “This vault is in use by another program” | Close the other copy of Simple Vault or `simple-vault-cli`. A sync that was cancelled may need a moment to stop |
| The AppImage does not start | Install `libfuse2`, or run it with `--appimage-extract-and-run` |
| No tray icon | Install the appindicator library (`libayatana-appindicator`); the Flatpak has none |
| No *Open as a drive* button | Linux only; install `fuse3`. Not available in the Flatpak |
| The browser extension cannot connect | Turn on Settings → *Browser integration* and check that the page shows steps for your browser; a browser must have been started once to be found, and one installed after the app started is found when you open Settings. Then restart the browser. Chromium installed as Snap cannot connect |
| An update says it cannot confirm it is current | The release information is more than 180 days old; download from the releases page and verify it as above |
| Windows or macOS warns about an unknown publisher | Expected: the builds have no code-signing certificate. Verify the download first |

## Where your data is

A vault is a folder. Unless you choose another place when you create it, it is in the app's data folder:

| System | Vaults and data | Settings |
| --- | --- | --- |
| Linux | `~/.local/share/simple-vault` | `~/.config/simple-vault` |
| Windows | `%APPDATA%\simple-vault` | `%APPDATA%\simple-vault` |
| macOS | `~/Library/Application Support/simple-vault` | the same |

For a portable copy, put an empty file named `simple-vault.portable` next to the program: everything then
stays in `simple-vault-data` beside it. Removing the app does not remove your vaults.

## Documentation

[Threat model](THREAT_MODEL.md) · [Cryptography](CRYPTOGRAPHY.md) · [Key management](KEY_MANAGEMENT.md) ·
[File formats](FILE_FORMAT.md) · [Architecture](ARCHITECTURE.md) · [Privacy](PRIVACY.md) ·
[Security policy](SECURITY.md) · [Building](BUILD.md) · [Contributing](CONTRIBUTING.md) ·
[Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md)

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your choice.
