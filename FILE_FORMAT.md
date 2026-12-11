# File formats (version 1)

All integers are big-endian. `‖` is concatenation. JSON is UTF-8. Binary values inside JSON
are lowercase hex. Readers must refuse a larger format version than they know.

This document is meant to be enough to recover data without Simple Vault.

## Sealed stream

```
0   4  magic "SVS1"
4   1  stream version = 1
5   1  cipher: 1 AES-256-GCM, 2 AES-128-GCM, 3 XChaCha20-Poly1305, 4 ChaCha20-Poly1305
6   1  log2 of the chunk size = 16
7   1  reserved = 0
8  32  salt
40  …  chunks
```

`stream key = HKDF-SHA256(ikm = parent key (32 bytes), salt = salt,
info = "simple-vault/stream/v1" ‖ bytes 0..8 ‖ context)`, 32 bytes long (16 for AES-128-GCM).

Each chunk is `AEAD(stream key, nonce, plaintext chunk)` with empty associated data and a
16-byte tag. Every chunk except the last holds exactly 65 536 plaintext bytes; the last holds
0 to 65 536. An empty plaintext is one empty last chunk.

`nonce = zeros(nonce length − 5) ‖ chunk index (u32) ‖ (1 if last chunk else 0)`.

## Keyslot (JSON object)

```json
{ "id": "16 bytes hex", "kind": "password | recovery | device | hello | fido2",
  "label": "text", "kdf": {"name":"argon2id","m_kib":262144,"t":4,"p":4},
  "salt": "32 bytes hex", "keyfile": false, "extra": "hex, kind specific",
  "wrapped": "hex: sealed stream of the 32-byte master key", "created": 1765400000 }
```

`kdf` is present only for `password` slots. The other forms are
`{"name":"scrypt","log_n":17,"r":8,"p":1}` and `{"name":"pbkdf2-sha256","iterations":600000}`.

Factors, 32 bytes each, in this order:

1. `password`: `KDF(password UTF-8, salt)`. `recovery`, `device`, `hello`, `fido2`: the
   32-byte secret of that method. A recovery code is Crockford base-32 of 20 random bytes
   (32 characters); its secret is `SHA-256("simple-vault/recovery/v1" ‖ the 20 bytes)`.
2. If `keyfile` is true: SHA-256 of the whole keyfile.
3. For a password slot that also requires a security key, its 32-byte `hmac-secret` output
   (`extra` then holds the credential ID).

A `fido2` slot's `extra` is a 32-byte salt followed by the credential ID; its secret is the key's
`hmac-secret` output for them, with the relying party `simplevault.local` and the PIN used.
A `hello` slot's `extra` is a 32-byte salt followed by the name of a Windows Hello key; its secret
is `SHA-256` of that key's signature over the salt.

`kek = HKDF-SHA256(ikm = factors, salt = salt, info = "simple-vault/kek/v1" ‖ binding)` where
`binding` is the compact JSON array `[id, kind, kdf-or-null, salt, keyfile, extra]`.
`wrapped` is a sealed stream with parent key `kek` and context `"keyslot"`.

## Vault folder

```
My Vault/
  vault.svault              header
  catalog/<gen>-<who>.svc   encrypted catalog snapshots (generation 16 hex; who: letters and
                            digits, the device ID and a random tag for each unlock)
  objects/<ab>/<32 hex>     encrypted file contents
```

### vault.svault

```
"SVAULT1\n" ‖ u32 length ‖ JSON body ‖ 32-byte HMAC-SHA256
```

Body: `{"format":1,"vault_id":"16 bytes hex","cipher":1,"created":…,"modified":…,"slots":[…]}`.
`modified` rises with every change to the header, so synchronisation can tell which of two
headers is newer.
MAC key: `HKDF-SHA256(master key, salt = vault_id, info = "simple-vault/header-mac/v1")`,
over every byte before the MAC.

### Catalog snapshot

A sealed stream, parent = master key, context `"catalog" ‖ vault_id`, containing JSON. The
newest valid generation is the current state. Older snapshots are kept for recovery and for
merging concurrent changes. Items hold their fields; file nodes hold a name, parent and a
list of versions, each with `object` (ID), `key` (that object's random parent key), `size`
and `sha256`. `remote` holds the sync destination, including the server password.

### Objects

`objects/<first two hex>/<object id>` is a sealed stream with that version's own key and
context `"object" ‖ object id`.

### Synchronised copy

A WebDAV folder or S3 prefix holds the same three names as a vault folder: `vault.svault`,
`catalog/` and `objects/`. Objects are uploaded before the snapshot that names them, the
header last. A downloaded snapshot is used only once every object it names is present with the
recorded size and digest. Superseded snapshots are deleted; objects never are, so the remote
only grows. After keys are rotated, an old remote is refused: use an empty folder.

## Packages: `.svpack` and `.svfile`

```
"SVPACK1\n" ‖ u32 header length ‖ JSON header ‖ entry streams ‖ index stream ‖ trailer
```

Header: `{"format":1,"kind":"pack"|"file","cipher":1,"package_id":"16 bytes hex",
"slots":[keyslot],"compression":"none"|"zstd"}`. The slot wraps the package master key.

Each file entry is a sealed stream with its own random parent key and context
`"entry" ‖ package_id`. With zstd, the plaintext of the stream is the compressed file.

The index is a sealed stream with parent = package master key and context
`"index" ‖ SHA-256(magic ‖ header length ‖ header)`. It holds JSON:
`{"entries":[{"path":"a/b.txt","dir":false,"size":…,"mtime":…,"mode":…,"offset":…,"length":…,
"key":"…","sha256":"…"}]}`. `offset` counts from the first byte after the header.

Trailer (24 bytes): `u64 index offset (from file start) ‖ u64 index length ‖ "SVPKEND1"`.

Paths are relative, `/`-separated. Readers must reject absolute paths, `.` and `..`
components, empty components, backslashes, NUL, and two entries that differ only in case.

### Split packages

`name.svpack.001`, `.002`, … are the bytes of one package cut at arbitrary points.

## Keyfiles: `.svkey`

Any file can be used as a keyfile. Those made by Simple Vault are the text
`SIMPLE-VAULT-KEY-1\n` followed by 64 hex characters (32 random bytes) and a newline.

## Backups

**Single file `.svbackup`:**

```
"SVBACK1\n" ‖ vault_id (16) ‖ records ‖ u16 0 ‖ HMAC-SHA256
record = u16 name length ‖ name ‖ u64 data length ‖ data
```

Records are the vault's own (already encrypted) files: `vault.svault`, the current catalog
snapshot and every object it refers to. MAC key:
`HKDF-SHA256(master key, salt = vault_id, info = "simple-vault/backup-mac/v1")`.

**Incremental backup folder `<name>.svbackups/`:** `objects/` shared between backups, and
`snapshots/<unix milliseconds>.svbm`:

```
"SVBMAN1\n" ‖ u32 length ‖ vault header bytes ‖ u32 length ‖ public JSON ‖ sealed stream
```

Public JSON is `{"objects":["<id>",…]}` (the IDs are already visible as file names). The sealed
stream (parent = master key, context `"backup" ‖ vault_id ‖ SHA-256(public JSON)`) holds
`{"created":…,"catalog":"<file name>","catalog_data":"hex"}`.
