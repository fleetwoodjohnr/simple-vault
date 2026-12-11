# Cryptography

Simple Vault implements no cryptographic primitive itself. It composes maintained RustCrypto
crates. The byte layouts are in [FILE_FORMAT.md](FILE_FORMAT.md); the key hierarchy and its
operations are in [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md).

This design has **not** had an independent security audit.

## Primitives

| Purpose | Algorithm | Crate |
|---|---|---|
| Authenticated encryption (default) | AES-256-GCM | `aes-gcm` |
| Authenticated encryption | AES-128-GCM | `aes-gcm` |
| Authenticated encryption | XChaCha20-Poly1305 | `chacha20poly1305` |
| Authenticated encryption | ChaCha20-Poly1305 | `chacha20poly1305` |
| Chunked streaming | STREAM (Hoang, Reyhanitabar, Rogaway, Vizár), BE32 counter | `aead-stream` |
| Password key derivation (default) | Argon2id v1.3 | `argon2` |
| Password key derivation (compatibility) | scrypt, PBKDF2-HMAC-SHA256 | `scrypt`, `pbkdf2` |
| Key separation | HKDF-SHA256 | `hkdf` |
| Header authentication | HMAC-SHA256 | `hmac` |
| Randomness | operating system CSPRNG | `getrandom` |

DES, 3DES, RC4, ECB, unauthenticated CBC and XOR schemes are not implemented, and the
parsers reject any algorithm or KDF identifier that is not in the table.

## One construction for all encryption

Everything encrypted by Simple Vault is a *sealed stream*:

1. A 32-byte random salt is drawn for each stream.
2. The stream key is `HKDF-SHA256(parent key, salt, "simple-vault/stream/v1" ‖ stream header ‖ context)`.
3. The plaintext is split into 64 KiB chunks, each encrypted with the chosen AEAD under the
   stream key. The nonce is `00…00 ‖ counter (32-bit big-endian) ‖ last-chunk flag`.

Consequences:

- **Nonces cannot repeat.** A stream key is used for exactly one stream, and inside it the
  counter is strictly increasing. This holds even for 96-bit-nonce AEADs and even if a parent
  key encrypts millions of streams.
- **Truncation, extension, reordering and deletion of chunks fail**, because the counter and
  last-chunk flag are part of the nonce.
- **A ciphertext cannot be moved** to another place: the context string (what the stream is,
  and which vault, object or package it belongs to) is part of the key.
- Large files are processed in constant memory and can be read from any offset.

Plaintext from earlier chunks is released before the final chunk has been checked. Every
caller that writes a file therefore writes to a temporary name and renames only after the
whole stream authenticated.

## Security profiles

All four AEADs are strong. Profiles differ mainly in how expensive each password guess is.

| Profile | Cipher | Argon2id (memory, passes, lanes) |
|---|---|---|
| Performance | AES-128-GCM | 64 MiB, 3, 4 |
| Balanced | AES-256-GCM | 128 MiB, 3, 4 |
| Strong (recommended) | AES-256-GCM | 256 MiB, 4, 4 |
| Maximum | XChaCha20-Poly1305 | 1 GiB, 4, 4 |
| Custom | any of the four | any supported KDF within the limits below |

The app measures the real unlock time on your machine rather than printing an estimate. It
may recommend a profile, but never changes one by itself.

## Parameter limits

Limits apply both when creating and when opening, so a hostile file cannot demand unbounded
memory or time, and cannot ask for a trivially weak derivation.

| KDF | Accepted range |
|---|---|
| Argon2id | memory 19 MiB – 4 GiB, passes 2–64, lanes 1–16, memory × passes ≤ 16 GiB |
| scrypt | log₂N 15–21, r 8–16, p 1–8, memory ≤ 2 GiB |
| PBKDF2-SHA256 | 600 000 – 50 000 000 iterations |

## What encryption does not hide

File and directory names, contents, tags, history and the search data are encrypted. An
observer of the storage can still see: the number of encrypted objects, their approximate
sizes, when files change, the algorithm and KDF parameters, the number and type of unlock
methods, and the name of the vault folder.
