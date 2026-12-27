# Threat model

Written before the implementation and revised as it lands. Not an audit.

## Assets

Passwords, one-time-password secrets, private keys, files and their names, vault master
keys, update signing keys.

## Trust boundaries

1. Disk, removable media, sync folders and servers: **untrusted**. They only see ciphertext.
2. Files received from others (packages, imports, previews): **hostile input**.
3. The webview: treated as less trusted than the Rust process. It has no filesystem, shell or
   network permission and receives a secret only when you reveal or edit that field.
4. Browser extension and local IPC: authenticated, narrow requests only.
5. Update server (GitHub): **untrusted**. Only signatures from the offline key count.

## Threats and answers

| Threat | Answer | Remaining risk |
|---|---|---|
| Stolen vault, package or backup | AEAD encryption; Argon2id; optional keyfile or security key | A weak password can be guessed offline. Local throttling cannot stop that |
| Modified, truncated or reordered ciphertext | STREAM chunking, context-bound keys, header MAC | Denial of service by destroying data. Keep backups |
| Rolling a vault back to an older copy | Not prevented | Whoever controls the storage can restore old, validly encrypted state |
| Weak master password | Strength shown, weak ones warned about; Argon2id makes each guess costly; failed unlocks are slowed in the app | Encryption cannot make a guessable password strong, and a copied vault is attacked outside the app |
| Damaged vault files | Everything is authenticated; the previous catalog is used if the newest is damaged; integrity check; backups | Damage to the only copy of an object loses that file |
| Someone at your unlocked computer | Idle, sleep and screen lock; a vault can also lock when its window closes, and can ask for the password before showing, copying or exporting secrets and files; wrong answers are slowed down | That question does not cover names, notes and other visible fields, or changing and deleting. Vaults stay unlocked after the window closes unless set otherwise, so the browser extension can fill |
| Unwanted export of plaintext | Exporting records asks for the master password; plain record formats and decrypted files warn first | Whoever uses an unlocked vault can read and copy from it |
| Another program swapping files mid-operation | Extraction stays inside the chosen folder through directory handles; writes go to temporary names and are renamed | A program running as you can change your files at any time |
| Nonce reuse | One-use stream keys | None known |
| Hostile package (traversal, links, bombs, huge headers) | Path rules, no link extraction, bounded headers and KDF, declared sizes enforced | Parser bugs. Parsers are fuzzed |
| Symlinks in imported folders | Never followed; reported as skipped | — |
| Hostile import from another password manager | Bounded sizes; a KeePass header is checked before the KeePass library reads it: no short fields, no unreasonable memory or time | A KeePass file whose password its sender also gives you can still unpack to more than memory holds, or hit a bug in that library, and stop the app |
| Dishonest or breached sync server | Only ciphertext is stored there; everything received is authenticated before use; HTTPS only; redirects not followed | It sees object counts, sizes and times, and can delete, withhold, or hand a new computer an older state, including a header with an old password. Rotate keys if a password leaked. Locking during a sync shows the lock screen at once, but if a request is stalled the keys are dropped only when it ends or times out (up to 30 minutes) |
| Lost or borrowed security key | The slot always needs the key and its PIN; keys block themselves after repeated wrong PINs | Untested with real keys. Anyone with the key, its PIN and the vault can open it without the password |
| Interrupted write or crash | Temp file, fsync, rename; immutable objects; kept snapshots | Hardware that lies about fsync |
| Two processes writing one vault | Per-vault lock file; sync merges concurrent snapshots | Network filesystems with broken locking |
| Memory, swap, core dumps | Zeroization, core dumps disabled, secrets kept out of logs | Copies in webview, OS and library memory; hibernation files |
| Clipboard monitoring | Auto-clear, history-exclusion hints | Any program may read the clipboard while it holds a secret |
| Shoulder surfing, screen capture | Masked by default; capture protection where the OS offers it | Linux offers none |
| Malicious website | The extension's script in pages holds no token, and the address it acts for is the browser's, not the page's; what it shows sits in a closed shadow root and acts only on real clicks and key presses, not when the page has made it transparent or put something over it; nothing is filled until you click; secrets only for the saved host or its registrable domain (Public Suffix List), never from https to http; top frame only; never on a page its site has sandboxed; origin rechecked at the moment of filling; lookalike domains called out | A site that controls one subdomain can be offered logins of its parent domain; a hijacked page of the right site receives what you fill; a page can imitate the box, or lay something over it that clicks pass through, which goes unnoticed |
| Another extension, or a stolen browser profile | Nothing is given before you approve the pairing in the app; the app keeps only a hash of the token and answers a fixed list of requests | The extension ID is not proof of anything: its public key is in this repository, so another unpacked extension can take the same ID and ask to pair. Approve only a pairing you started. A copied profile together with access to your account here could ask for logins by address while a vault is unlocked |
| Browser in a Flatpak that has been taken over | What the app puts in the browser's folder is written through directory handles that refuse links leading out of it | It can use its own pairing like the extension could. |
| Local process talking to the app | Owner-only socket and pairing token | Malware running as you is out of scope |
| Tampered or stale update | Offline-signed metadata with expiry and version floor, signed artifacts | Compromise of the build runner before signing; provenance is checked, not rebuilt |
| Compromised dependency | Lockfiles, audit in CI, pinned actions | Cannot be eliminated |
| Stolen computer with Windows Hello unlock on | The key slot opens only with a signature Windows releases after face, fingerprint or PIN; off by default | Never tried on real hardware; as strong as your Windows sign-in, and a short PIN is protected only by Windows’ own attempt limit |
| Files shown as a drive | Off until you open it and confirm; read-only unless you allow saving; data being saved stays in memory; no programs run from it, only your user; closed and its keys dropped on lock, sleep and screen lock, even with a file open | Every program running as you can read it, and change it if you allowed saving, while open (old versions and the Trash are the way back); thumbnails, caches and recent-file lists made by other programs stay afterwards |
| Temporary files from external viewers | Built-in previews; warning before external open | Other programs keep their own caches |
| Deleted plaintext recovery | Encrypt from the start; wiping offered with its limits stated | SSDs, copy-on-write filesystems and snapshots keep old blocks |
| Reading a second factor with the password | Warned when you store both | Your choice |

## Out of scope

A compromised operating system, a malicious administrator, hardware keyloggers, memory
inspection while unlocked, and coercion.

## No back door

There is no recovery path other than the methods you set up. If you lose all of them, the
data cannot be recovered by anyone.
