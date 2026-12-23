# Privacy

Simple Vault has no account, analytics, telemetry, crash reporting or server of its own.

## Network requests

| What | When | Sent | Switch |
|---|---|---|---|
| Update check | Daily by default | An ordinary HTTPS request to GitHub for release files | Settings → Updates |
| Update download | Only when you confirm it | The same | — |
| Sync | Only when you set it up and press "Sync now" or "Download a synced vault" | To your own server: encrypted vault files, and the user name and password or key you gave for it | Security Center → Sync |
| Signing your own Firefox extension | Only when you press "Sign" | To addons.mozilla.org: the extension's code and a short-lived token made with your API key. Nothing from your vaults | Never automatic |
| Breach check | Only when you press "Check for known breaches" and confirm | To haveibeenpwned.com: the first five characters of each password's SHA-1 fingerprint, and the program name `simple-vault` | Never automatic |

GitHub and haveibeenpwned.com see your IP address and the request, as any web server does. No
name, address or other personal detail is included. For the breach check, the service learns which
five-character ranges were asked for, which does not identify a password; the comparison happens on
your computer. The Reader makes no network requests at all.

"Open website" on a record opens your browser at that address.

## Browser extension

Off until you turn it on. It talks only to the app on this computer, never to the network. (In
Firefox, the browser itself asks GitHub now and then whether the extension has a newer version;
GitHub sees your IP address and the request.) A
small script of its own runs in the top frame of web pages to find login fields. It tells the app
a page's address only when you click a login field, sign in, or press its toolbar button. A
password you sign in with waits in the browser's memory, never on disk, for at most two minutes,
until you save or dismiss it. The extension keeps a connection token, and the sites you told it
never to save for, in the browser's extension storage. The app records each connected browser's name, date and a hash of that token
in its settings file.

## On your computer

- Vaults, packages and backups are encrypted. What an observer of those files can still learn is
  listed in [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md).
- The settings file (not encrypted) lists vault locations, interface preferences, and times of
  failed unlock attempts until they are moved into the vault's encrypted log.
- Files you export are ordinary, unencrypted files.
- Copied secrets are on the system clipboard until cleared; clipboard managers may keep them.
