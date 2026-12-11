Pre-release of Simple Vault. **Not independently audited**: keep another copy of anything
important.

New in 0.4.0:

- A drive can now be opened to **allow saving** (read-only is still the default). A saved file
  becomes a new version and deleted files go to the vault's Trash. Limits worth knowing:
  - 256 MB per file, as a file being saved is held in memory.
  - Locking, sleep and screen lock discard whatever a program has not finished saving.
  - Your file manager's "Move to Trash" is refused; choose to delete instead.
  - Not yet tried with particular editors. Some save by renaming the old file aside, which leaves
    its earlier versions in the Trash.

Experimental: Windows Hello and security-key unlock (never used on real hardware), the browser
extension, and WebDAV and S3 sync.

Tested (automated) on Linux x86_64 only. Windows and macOS builds are unsigned and have not been
run by a person.
