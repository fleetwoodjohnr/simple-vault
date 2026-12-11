# Privacy

Simple Vault has no account, analytics, telemetry, crash reporting or server of its own.

## Network requests

| What | When | Sent | Switch |
|---|---|---|---|
| Update check | Daily by default | An ordinary HTTPS request to GitHub for release files | Settings → Updates |
| Update download | Only when you confirm it | The same | — |

GitHub sees your IP address and the request, as for any download. Nothing about you or your
vaults is included. The Reader makes no network requests at all.

"Open website" on a record opens your browser at that address.

## On your computer

- Vaults, packages and backups are encrypted. What an observer of those files can still learn is
  listed in [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md).
- The settings file (not encrypted) lists vault locations, interface preferences, and times of
  failed unlock attempts until they are moved into the vault's encrypted log.
- Files you export are ordinary, unencrypted files.
- Copied secrets are on the system clipboard until cleared; clipboard managers may keep them.
