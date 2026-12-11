Pre-release of Simple Vault. **Not independently audited**: keep another copy of anything
important.

New in 0.3.0:

- Open a vault's files as a **read-only** drive in your file manager (Linux with `fuse3`; not in
  the Flatpak). Locking removes it.
- Quick search shows favorites and recently used records before you type.
- **Experimental** Windows Hello unlock. Never run on a computer with Windows Hello; your
  password keeps working.

Still experimental from 0.2.0: the browser extension, WebDAV and S3 sync, and security-key unlock.

Tested (automated) on Linux x86_64 only. Windows and macOS builds are unsigned and have not been
run by a person.
