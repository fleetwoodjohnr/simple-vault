Pre-release of Simple Vault. **Not independently audited**: keep another copy of anything
important.

New in 0.2.0, all **experimental**:

- Browser extension for the Linux app: unpack `Simple-Vault-extension_0.2.0.zip` and load it as
  described in the README. Tested in Chromium only.
- Sync to WebDAV or S3-compatible storage. Tested against a stand-in server, not a real one.
- Unlock with a FIDO2 security key (Linux). Never used with a real key; your password keeps
  working.

Also: locking no longer waits behind a long operation.

Tested (automated) on Linux x86_64 only. Windows and macOS builds are unsigned and have not been
run by a person.
