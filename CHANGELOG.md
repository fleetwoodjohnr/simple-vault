# Changelog

## 1.5.2

Security fixes, found in a review of the source. None is known to have been used.

- Linux, browsers installed as a Flatpak: such a browser, if taken over, could plant links in its own
  folder that made Simple Vault write or delete files outside its sandbox, and so get a program of
  its own started by another browser. Links that lead out of the folder are now refused.
- Browser extension: nothing is offered or filled on a page that its own site has sandboxed because
  it does not trust the content (`Content-Security-Policy: sandbox`). Reload the extension after
  updating.
- *Ask for the password before showing or copying secrets* could be got around through one-time codes
  on the screen, by copying or moving records to another vault, and by changing a hidden field to a
  visible type. It now covers these, and files too: previews, exports, attachments, packages and
  copies to another vault.
- Wrong passwords in *confirm your password* prompts are slowed down like those on the lock screen.
- Locking always closes an open package, also at sleep or screen lock when no vault was open.
- Importing a damaged or hostile KeePass file can no longer stop the app, or make it use any amount of
  memory, before the password is checked.
- `simple-vault-cli unlock`: control characters in names are not sent to the terminal.

## 1.5.1

- Linux: the Open, Save and folder dialogs are now your desktop's own, so they follow the file
  manager you chose, such as Simple Files 0.2. They need `xdg-desktop-portal`, which nearly every
  desktop has; without it, `zenity` is used if installed.

## 1.5.0

- Browser extension on Windows and macOS, as well as Linux: Chrome, Chromium, Brave, Edge and
  Firefox. Safari is not supported.
- *Start in the background when you log in* is offered on Windows and macOS too.
- Firefox keeps the extension: it is now signed by Mozilla, downloaded from the release, and
  updates itself. It needs Firefox 142 or later.
- Settings → *Browser extension* → *Sign your own Firefox extension*: have Mozilla sign a copy
  under your own account. The key is kept in your vault.
- Linux: Firefox installed as a Flatpak or Snap, and newer Firefox profiles under `~/.config`, are
  found.

## 1.4.1

- The README is now a manual with pictures: first vault, records, importing, files, packages,
  health checks, backups and settings. The app itself is unchanged.

## 1.4.0

- Browser extension: click a login field and the logins saved for the site appear in a box under
  it; clicking one fills it in. After you sign in with a new or changed password, a card offers to
  save it (*Save*, *Never for this site*, *Not now*). While your vaults are locked the box offers
  *Unlock Simple Vault*, and the window that comes up for it goes away again after unlocking.
  After updating, press *Reload* for the extension on the browser's extensions page.
- Settings → *Start in the background when you log in* (Linux): Simple Vault starts hidden, so the
  extension works without opening the window.
- Closing the window no longer locks the vaults; they lock after inactivity, sleep and screen lock
  as before. A vault's Security settings can lock it when the window closes.

## 1.3.0

- The `.deb` and `.rpm` packages update themselves. Settings → Updates → *Install…* downloads the
  new package, checks it against the signed release information and its own signature, locks every
  vault, and has the system's package manager install it (dnf, zypper or yum; apt-get on Debian and
  Ubuntu). Your computer asks for your password, then Simple Vault restarts. Releases sign the
  packages and list them in the update feed. Coming from 1.2.0 or earlier, install 1.3.0 by hand
  once: older copies don't install packages.
- Browser extension setup: the app now carries the extension and puts it where each browser it
  finds can load it (for a Flatpak browser, inside that browser's own folder), keeping it up to date
  with the app. Settings → Browser extension shows each browser's steps, with buttons that copy the
  extensions page's address and the folder. No separate download needed.

## 1.2.0

- Browser extension: browsers installed as Flatpak (Brave, Chrome, Chromium, Edge) can now connect.
  The app puts a small relay program and its own socket inside the browser's data folder, so no
  Flatpak permissions change. Brave Beta and Nightly are registered, and Brave is named as Brave
  when it connects.
- The other Simple Suite apps can save a file straight into a vault (*Save a Copy to Simple Vault*
  in Docs, Cell, Viz and SimpleCAD; *Save to Simple Vault* in Budget, Pod and Share). They start `simple-vault --to-vault <file>`:
  the file goes to the vault's Files, after unlocking if the vault is locked, without the
  “package or vault” question. The original stays where it was.
- A theme button beside the colour button switches between light, dark and the system's theme.
- An AppImage that starts Simple Vault no longer has its own path taken for Simple Vault's (in the
  browser's host manifest, the file-manager menu and portable mode).

## 1.1.0

- Ctrl+C on a selected record copies its password and Ctrl+Shift+C its username; the arrow keys
  move through the list.
- A new login starts with a generated password (Settings can turn this off), and Ctrl+Enter saves.
- The list shows the website, tags, modified date and copy buttons.
- A colour button in the sidebar and in Settings changes the highlight colour (eight choices,
  each checked for readable text in light and dark).
- New icon in the style of the other Simple Suite apps, in emerald; the default highlight is
  emerald instead of slate.

## 1.0.0

- First stable release.
- New icon, a safe’s combination dial, with steel-grey highlights in place of purple.
- Sync is now also tested against real WebDAV and S3 server software.
- Fixed: two computers with the same device ID (copied settings, a cloned disk) could overwrite
  each other’s changes when synchronising.

## 0.4.0

- A drive can be opened to allow saving: files are stored as new versions when closed, and
  deleted ones go to Trash. Saving counts as using the vault; locking discards what is not yet
  saved. A file manager’s own “Move to Trash” is refused: choose to delete instead.

## 0.3.0

- Experimental Windows Hello unlock, never yet run on a computer with Hello.
- Open a vault’s files as a read-only drive (Linux).
- Quick search shows favorites and recently used records before you type.

## 0.2.0

- Experimental sync to WebDAV or S3-compatible storage.
- Experimental browser extension (Linux): fill, save and update logins, one-time codes.
- Locking no longer waits for a long operation to finish.
- Experimental unlock with a FIDO2 security key (Linux), never yet used with a real one.
- Vaults in folders shared between computers pick up each other's changes, and keyring
  unlock is kept per computer.

## 0.1.1

- Optional unlock through the system keyring (off by default).
- Settings says so when there is no system tray.

## 0.1.0 — first pre-release

- Encrypted vaults with password, keyfile and recovery key, and security profiles.
- Records with custom fields, history, attachments, tags and trash; password generator; one-time codes.
- Encrypted files and folders with previews and versions.
- Import from other password managers; encrypted, KeePass and plain exports.
- Password health checks and an on-request breach check.
- Command-line tool, `simple-vault-cli`.
- Encrypted copy of the recovery key; removing originals after adding files.
- Built-in help, first-run setup, quick-access shortcut, file-manager menu, notifications.
- Portable encrypted packages and Simple Vault Reader.
- Full and incremental backups with verified restore.
- Auto-lock, clipboard clearing, Security Center, integrity check, activity log.
- Signed releases and in-app updates.
