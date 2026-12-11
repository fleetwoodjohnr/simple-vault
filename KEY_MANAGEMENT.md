# Key management

How keys are made, wrapped, changed and discarded. Primitives are in
[CRYPTOGRAPHY.md](CRYPTOGRAPHY.md), byte layouts in [FILE_FORMAT.md](FILE_FORMAT.md).

## Hierarchy

```
password ── Argon2id(salt) ─┐
keyfile ── SHA-256 ─────────┼─ HKDF ─> key-encryption key ─> unwraps ─┐
recovery key ───────────────┘                                          │
                                                          vault master key (random, 256-bit)
                                                                       │
                          ┌────────────────────────────────────────────┼──────────────────┐
                    catalog snapshots                            header MAC        per-file keys
                  (records, names, tags,                                         (random, stored in
                   history, activity log)                                          the catalog)
```

- The **master key** is random. No password is ever used to encrypt data directly.
- Each **keyslot** is one independent way to unwrap the master key. Its public fields (kind,
  key-derivation parameters, salt, whether a keyfile is needed) are mixed into the
  key-encryption key, so editing the header cannot remove a requirement.
- Every stored file has **its own random key**, kept inside the encrypted catalog.
- A **package** has its own master key and keyslots and shares nothing with any vault.
- The master password is never stored, in any form.

## Unlock methods

| Method | What it needs | Notes |
|---|---|---|
| Master password | password, plus keyfile if configured | Exactly one such slot |
| Recovery key | 32-character code | Opens the vault alone, without password or keyfile |
| System keyring (off by default) | being signed in to the account that turned it on | See below |

**Security-key unlock** (experimental, Linux, never yet used with a real key) adds a keyslot
opened by a FIDO2 key's `hmac-secret` and its PIN, without the password or keyfile. Enrolling
touches the key three times: once to make the credential and twice to check that it repeats its
answer. The key's credential is not removed when you remove the slot; it takes no space on keys
that do not store it. Rotating keys removes the slot.

**Windows Hello unlock** (experimental, never run on a computer with Hello) adds a keyslot
opened by a signature from a Hello key made for it, which Windows releases after a face,
fingerprint or PIN check. Enrolment signs twice and writes nothing unless both signatures match.
The Hello key stays on the computer after the slot is removed; it opens nothing then.

**System keyring unlock** stores a random key in the operating system's credential store
(Secret Service, Credential Manager or Keychain), which opens its own keyslot without the
password or keyfile. It is not biometric: anyone using your signed-in account, and any program
running as you, can obtain that key and open the vault. Actions that ask for the master
password (such as exporting) still ask for it. Changing the password does not turn it off.
Removing it, rotating keys, or removing the vault from the list deletes the stored key; if the
vault's drive is not connected when you remove it from the list, the entry stays in the keyring.
Tested on Linux with GNOME Keyring; **never run** on Windows or macOS.

A **keyfile** (`.svkey`, or any file up to 64 MiB) is a second factor: both it and the
password are required. Changing one byte of it, or losing it, leaves only the recovery key.

## Operations

| Operation | What changes | What does not |
|---|---|---|
| Change password, keyfile or KDF | the password keyslot is replaced | master key, stored data |
| New recovery key | the recovery slot is replaced; the old code stops working | everything else |
| Remove an unlock method | its slot is deleted | the password slot cannot be removed |
| Rotate keys / change algorithm | new master key, new per-file keys, all data re-encrypted; the password is kept, a new recovery key is issued, other slots are dropped | your records and files |

Changing the password does **not** protect against someone who already copied the vault and
knew the old password: their copy still opens. If a password may be known to someone else,
change it and then rotate the keys.

Backups are copies of the vault as it was. An older backup opens with the password and
recovery key of that time, whatever you change afterwards. Delete backups you no longer trust.

Rotation takes a full backup first. The vault switches to the new key in one atomic header
write; if it is interrupted before that, the vault is unchanged, and if after, the next unlock
completes it.

## In memory

Keys and passwords are held in buffers that are overwritten when dropped (`zeroize`).
Locking drops the vault's keys, cancels running operations, closes open packages and clears
a secret still on the clipboard. Release builds disable core dumps. The operating system may
still have swapped or hibernated memory to disk, and the web view that draws the interface
keeps copies of text it displayed or received that the app cannot wipe. Full-disk encryption
covers swap and hibernation.

## Losing access

There is no back door, escrow or reset. If the password (or its keyfile) and the recovery key
are both lost, the data cannot be recovered by anyone.
