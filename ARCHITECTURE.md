# Architecture

```
crates/crypto     AEADs, key derivation, keyslots, the sealed stream
crates/core       vaults, records, files, packages, backups, one-time codes, generator,
                  settings, release-information checks. No UI, no network.
crates/platform   clipboard, session lock and sleep notifications, process hardening
crates/shell      commands shared by the app and the Reader: native pickers, progress, packages
src-tauri, src    Simple Vault (Rust commands, React interface)
reader            Simple Vault Reader: a second binary with only the package commands
e2e               end-to-end tests driving the real binaries
```

## The interface boundary

The web view is treated as untrusted.

- It has no filesystem, shell, process or network permission, and a CSP that allows no remote
  content. `src-tauri/build.rs` is the allow-list of commands; a test keeps it, the handlers and
  the TypeScript wrapper identical.
- It never names a path. Native dialogs run in Rust and return a token.
- Lists carry no secrets. One field is sent only when you reveal it; copying happens in Rust.
- Keys exist only in Rust, inside an unlocked `Vault`. Locking drops it.

## Storage

A vault is a folder: a header with keyslots, encrypted catalog snapshots, and immutable
encrypted objects for file contents (see [FILE_FORMAT.md](FILE_FORMAT.md)). Search runs in
memory, so there is no database or index on disk. Writes go to a temporary file, are synced and
renamed. Snapshots from several computers are merged record by record, keeping conflicting
versions as copies.

The whole catalog is rewritten on each change. That is simple and safe, and fine for tens of
thousands of entries; it is not designed for millions.
