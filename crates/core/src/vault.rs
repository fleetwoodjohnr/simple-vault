//! An unlocked vault: the header, the master key, the catalog and the object store.
//! See FILE_FORMAT.md for the layout on disk.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use simple_vault_crypto::{
    Cipher, Factors, Kdf, Key, SealedReader, Slot, SlotKind, decrypt, encrypt, new_recovery_code, open, random, seal,
};
use zeroize::Zeroizing;

use crate::model::{CATALOG_FORMAT, Catalog, Event, Version};
use crate::paths::{AtomicFile, write_private};
use crate::{Error, Result, now};

pub const HEADER_FILE: &str = "vault.svault";
const MAGIC: &[u8; 8] = b"SVAULT1\n";
const MAX_HEADER: usize = 1 << 20;
const SNAPSHOTS_KEPT: usize = 5;
const ANCESTORS_KEPT: usize = 256;
const PENDING: &str = "pending.svcnew";

/// The public part of a vault: readable without any password, authenticated once unlocked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub format: u32,
    #[serde(with = "hex::serde")]
    pub vault_id: [u8; 16],
    pub cipher: Cipher,
    pub created: i64,
    /// When the unlock methods last changed, so a sync knows which header is newer. Zero in
    /// vaults from 0.1.x.
    #[serde(default)]
    pub modified: i64,
    pub slots: Vec<Slot>,
}

impl Header {
    pub fn password_slot(&self) -> Option<&Slot> {
        self.slots.iter().find(|s| s.kind == SlotKind::Password)
    }

    fn encode(&self, master: &Key) -> Result<Vec<u8>> {
        let body = serde_json::to_vec(self)?;
        let mut out = Vec::with_capacity(body.len() + 44);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        let mut mac = header_key(master, &self.vault_id).mac();
        mac.update(&out);
        out.extend_from_slice(&mac.finish());
        Ok(out)
    }

    /// Parses without authenticating; call [`Header::verify`] once the master key is known.
    pub fn parse(bytes: &[u8]) -> Result<Header> {
        let bad = || Error::Corrupt("this is not a Simple Vault header".into());
        if bytes.len() < 44 || &bytes[..8] != MAGIC {
            return Err(bad());
        }
        let len = u32::from_be_bytes(bytes[8..12].try_into().map_err(|_| bad())?) as usize;
        if len > MAX_HEADER || bytes.len() != 12 + len + 32 {
            return Err(bad());
        }
        #[derive(Deserialize)]
        struct Probe {
            format: u32,
        }
        let probe: Probe = serde_json::from_slice(&bytes[12..12 + len])?;
        if probe.format != 1 {
            return Err(Error::Corrupt("this vault was made by a newer version of Simple Vault".into()));
        }
        Ok(serde_json::from_slice(&bytes[12..12 + len])?)
    }

    pub(crate) fn verify(&self, bytes: &[u8], master: &Key) -> Result<()> {
        let split = bytes.len() - 32;
        let mut mac = header_key(master, &self.vault_id).mac();
        mac.update(&bytes[..split]);
        mac.verify(&bytes[split..]).map_err(|_| Error::Corrupt("the vault header has been altered".into()))
    }
}

fn header_key(master: &Key, vault_id: &[u8; 16]) -> Key {
    master.subkey(vault_id, b"simple-vault/header-mac/v1")
}

fn context(label: &str, id: &[u8]) -> Vec<u8> {
    [label.as_bytes(), id].concat()
}

/// Reads the public header of the vault in `dir`.
pub fn read_header(dir: &Path) -> Result<Header> {
    Header::parse(&read_header_bytes(dir)?)
}

fn read_header_bytes(dir: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    match File::open(dir.join(HEADER_FILE)) {
        Ok(f) => f.take(MAX_HEADER as u64 + 64).read_to_end(&mut bytes)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::NotFound("the vault")),
        Err(e) => return Err(e.into()),
    };
    Ok(bytes)
}

/// Unwraps and authenticates a header held in memory (for backups).
pub(crate) fn unlock_header(bytes: &[u8], kind: SlotKind, factors: &Factors) -> Result<(Header, Key)> {
    let header = Header::parse(bytes)?;
    let master = unwrap_any(&header, kind, factors)?;
    header.verify(bytes, &master)?;
    Ok((header, master))
}

pub(crate) fn decode_snapshot(master: &Key, vault_id: &[u8; 16], sealed: &[u8]) -> Result<Catalog> {
    decode_catalog(&open(master, &context("catalog", vault_id), sealed)?)
}

/// Accepts either the vault folder or the `vault.svault` file inside it.
pub fn vault_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if path.file_name().is_some_and(|n| n == HEADER_FILE) => parent.to_path_buf(),
        _ => path.to_path_buf(),
    }
}

pub struct CreateOptions<'a> {
    pub cipher: Cipher,
    pub kdf: Kdf,
    pub keyfile: Option<&'a Key>,
    pub recovery: bool,
}

/// Counts and hashes everything read through it, and can stop the operation.
struct Tracked<'a, R> {
    inner: R,
    hash: Sha256,
    count: u64,
    progress: Progress<'a>,
}

/// Called with the number of bytes just processed; returning `false` cancels.
pub type Progress<'a> = &'a mut dyn FnMut(u64) -> bool;

pub fn no_progress() -> impl FnMut(u64) -> bool {
    |_| true
}

impl<R: Read> Read for Tracked<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.count += n as u64;
        if !(self.progress)(n as u64) {
            // Not `ErrorKind::Interrupted`: callers retry that forever.
            return Err(io::Error::other(Cancel));
        }
        Ok(n)
    }
}

/// Marks an I/O error as a user cancellation.
#[derive(Debug, thiserror::Error)]
#[error("cancelled")]
struct Cancel;

struct HashingWriter<'a, W> {
    inner: W,
    hash: Sha256,
    progress: Progress<'a>,
}

impl<W: Write> Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        if !(self.progress)(n as u64) {
            return Err(io::Error::other(Cancel));
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn cancelled_or(e: simple_vault_crypto::Error) -> Error {
    match e {
        simple_vault_crypto::Error::Io(e) if e.get_ref().is_some_and(|i| i.is::<Cancel>()) => Error::Cancelled,
        e => e.into(),
    }
}

pub struct Vault {
    dir: PathBuf,
    header: Header,
    master: Key,
    pub catalog: Catalog,
    generation: u64,
    device: String,
    /// Snapshot file names already merged into `catalog`.
    seen: BTreeSet<String>,
    /// Problems found while opening, to show the user.
    pub warnings: Vec<String>,
    _lock: File,
}

/// An exclusive lock for the life of the returned file.
fn lock_dir(dir: &Path) -> Result<File> {
    let file = fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(".lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::Busy),
        // Some network and FUSE filesystems cannot lock; sync merging covers concurrent writers.
        Err(TryLockError::Error(e)) if e.kind() == io::ErrorKind::Unsupported => Ok(file),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Names what this opening of a vault writes. Device IDs get duplicated (copied settings, a cloned
/// disk), and two computers writing one snapshot name would lose one computer's changes.
fn writer(device: &str) -> String {
    format!("{device}{}", hex::encode(simple_vault_crypto::random::<4>()))
}

fn snapshot_name(generation: u64, device: &str) -> String {
    format!("{generation:016x}-{device}.svc")
}

pub(crate) fn snapshot_generation(name: &str) -> Option<u64> {
    let (generation, rest) = name.split_once('-')?;
    if generation.len() != 16 || !rest.ends_with(".svc") {
        return None;
    }
    // The name becomes a path here and on remotes: nothing but what `snapshot_name` writes.
    if !rest.trim_end_matches(".svc").bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    u64::from_str_radix(generation, 16).ok()
}

fn decode_catalog(bytes: &[u8]) -> Result<Catalog> {
    let catalog: Catalog = serde_json::from_slice(bytes)?;
    if catalog.format > CATALOG_FORMAT {
        return Err(Error::Corrupt("this vault was saved by a newer version of Simple Vault".into()));
    }
    Ok(catalog)
}

impl Vault {
    /// Creates a vault in `dir`, which must not exist or be empty. Returns the recovery code if
    /// one was requested; it is not stored anywhere.
    pub fn create(dir: &Path, password: &[u8], options: &CreateOptions, device: &str) -> Result<(Vault, Option<Zeroizing<String>>)> {
        if password.is_empty() {
            return Err(Error::invalid("a master password is required"));
        }
        options.kdf.validate()?;
        if dir.exists() && fs::read_dir(dir)?.next().is_some() {
            return Err(Error::invalid("choose an empty folder or a new name for the vault"));
        }
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        let _ = fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        fs::create_dir_all(dir.join("catalog"))?;
        fs::create_dir_all(dir.join("objects"))?;
        let lock = lock_dir(dir)?;

        let master = Key::random();
        let t = now();
        let mut slots = vec![Slot::new(
            SlotKind::Password,
            "Master password",
            Some(options.kdf),
            options.cipher,
            &Factors::password(password).with_keyfile(options.keyfile),
            Vec::new(),
            &master,
            t,
        )?];
        let mut code = None;
        if options.recovery {
            let (text, secret) = new_recovery_code();
            slots.push(Slot::new(
                SlotKind::Recovery,
                "Recovery key",
                None,
                options.cipher,
                &Factors::secret(&secret),
                Vec::new(),
                &master,
                t,
            )?);
            code = Some(text);
        }
        let header = Header { format: 1, vault_id: random(), cipher: options.cipher, created: t, modified: t, slots };
        let mut vault = Vault {
            dir: dir.to_path_buf(),
            header,
            master,
            catalog: Catalog::new(),
            generation: 0,
            device: writer(device),
            seen: BTreeSet::new(),
            warnings: Vec::new(),
            _lock: lock,
        };
        vault.write_header()?;
        vault.log("vault-created", "");
        vault.save()?;
        Ok((vault, code))
    }

    /// Unlocks with the first slot of `kind` that accepts the factors.
    pub fn unlock(dir: &Path, kind: SlotKind, factors: &Factors, device: &str) -> Result<Vault> {
        let bytes = read_header_bytes(dir)?;
        let header = Header::parse(&bytes)?;
        let master = unwrap_any(&header, kind, factors)?;
        header.verify(&bytes, &master)?;
        let lock = lock_dir(dir)?;
        let mut vault = Vault {
            dir: dir.to_path_buf(),
            header,
            master,
            catalog: Catalog::new(),
            generation: 0,
            device: writer(device),
            seen: BTreeSet::new(),
            warnings: Vec::new(),
            _lock: lock,
        };
        vault.load()?;
        Ok(vault)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn id(&self) -> String {
        hex::encode(self.header.vault_id)
    }

    /// The folder name, which is the vault's name.
    pub fn name(&self) -> String {
        self.dir.file_name().map_or_else(|| "Vault".into(), |n| n.to_string_lossy().into_owned())
    }

    pub(crate) fn master(&self) -> &Key {
        &self.master
    }

    fn snapshot_names(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = fs::read_dir(self.dir.join("catalog"))?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| snapshot_generation(n).is_some())
            .collect();
        names.sort();
        Ok(names)
    }

    fn read_snapshot(&self, path: &Path) -> Result<Catalog> {
        decode_snapshot(&self.master, &self.header.vault_id, &fs::read(path)?)
    }

    /// File name of the newest snapshot written or read.
    pub(crate) fn latest_snapshot(&self) -> Result<String> {
        self.seen.iter().next_back().cloned().ok_or(Error::NotFound("a saved state"))
    }

    fn load(&mut self) -> Result<()> {
        // A key rotation that was interrupted after the header changed.
        let pending = self.dir.join("catalog").join(PENDING);
        if pending.exists()
            && let Ok(catalog) = self.read_snapshot(&pending)
        {
            let generation = self.snapshot_names()?.iter().filter_map(|n| snapshot_generation(n)).max().unwrap_or(0) + 1;
            fs::rename(&pending, self.dir.join("catalog").join(snapshot_name(generation, &self.device)))?;
            drop(catalog);
        }

        let names = self.snapshot_names()?;
        let mut valid: BTreeMap<String, Catalog> = BTreeMap::new();
        let mut damaged = Vec::new();
        for name in &names {
            match self.read_snapshot(&self.dir.join("catalog").join(name)) {
                Ok(c) => {
                    valid.insert(name.clone(), c);
                }
                Err(e) => damaged.push((name.clone(), e)),
            }
        }
        let superseded: HashSet<String> = valid.values().flat_map(|c| c.ancestors.iter().cloned()).collect();
        let heads: Vec<String> = valid.keys().filter(|n| !superseded.contains(*n)).cloned().collect();
        self.generation = valid.keys().filter_map(|n| snapshot_generation(n)).max().unwrap_or(0);
        let newest_damaged = damaged.iter().filter_map(|(n, _)| snapshot_generation(n)).max().unwrap_or(0);
        if newest_damaged > self.generation {
            self.warnings.push("The latest saved state is damaged. An earlier one was opened; recent changes may be missing.".into());
        }
        self.seen = valid.keys().cloned().collect();
        let mut heads = heads.into_iter().rev();
        let Some(first) = heads.next() else {
            return Err(match damaged.pop() {
                Some((_, e)) => Error::Corrupt(format!("no readable saved state: {e}")),
                None => Error::Corrupt("the vault has no saved state".into()),
            });
        };
        let mut catalog = valid.remove(&first).ok_or(Error::NotFound("snapshot"))?;
        let mut merged = false;
        for name in heads {
            if let Some(other) = valid.remove(&name) {
                catalog.merge(other);
                merged = true;
            }
        }
        self.catalog = catalog;
        if merged {
            self.save()?;
        }
        Ok(())
    }

    /// Merges snapshots written by other devices since this vault was loaded.
    pub fn refresh(&mut self) -> Result<bool> {
        let mut changed = false;
        // A password or unlock method changed on another computer. One that doesn't verify with
        // our key (rotated elsewhere, or half copied) is left for `save` to refuse.
        if let Ok(bytes) = read_header_bytes(&self.dir)
            && let Ok(header) = Header::parse(&bytes)
            && header.verify(&bytes, &self.master).is_ok()
            && header.modified >= self.header.modified
            && header.slots.iter().map(|s| s.id).ne(self.header.slots.iter().map(|s| s.id))
        {
            self.header = header;
            changed = true;
        }
        for name in self.snapshot_names()? {
            if self.seen.contains(&name) {
                continue;
            }
            // A snapshot still being copied in fails authentication; try again next time.
            if let Ok(other) = self.read_snapshot(&self.dir.join("catalog").join(&name)) {
                self.catalog.merge(other);
                self.generation = self.generation.max(snapshot_generation(&name).unwrap_or(0));
                self.seen.insert(name);
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Writes the catalog as a new snapshot. Earlier ones stay for recovery.
    pub fn save(&mut self) -> Result<()> {
        // Another program rotating the keys or an unmounted drive must not be overwritten.
        let bytes = read_header_bytes(&self.dir)?;
        Header::parse(&bytes)?
            .verify(&bytes, &self.master)
            .map_err(|_| Error::invalid("the vault's keys were changed elsewhere; lock it and unlock it again"))?;
        self.refresh()?;
        let name = snapshot_name(self.generation + 1, &self.device);
        let mut ancestors: BTreeSet<String> = self.catalog.ancestors.drain(..).collect();
        ancestors.extend(self.seen.iter().cloned());
        let skip = ancestors.len().saturating_sub(ANCESTORS_KEPT);
        self.catalog.ancestors = ancestors.into_iter().skip(skip).collect();
        let plain = Zeroizing::new(serde_json::to_vec(&self.catalog)?);
        let sealed = seal(self.header.cipher, &self.master, &context("catalog", &self.header.vault_id), &plain)?;
        write_private(&self.dir.join("catalog").join(&name), &sealed)?;
        self.generation += 1;
        self.seen.insert(name);

        let names = self.snapshot_names()?;
        let superseded: Vec<&String> = names.iter().filter(|n| self.catalog.ancestors.contains(n)).collect();
        for old in superseded.iter().take(superseded.len().saturating_sub(SNAPSHOTS_KEPT - 1)) {
            let _ = fs::remove_file(self.dir.join("catalog").join(old));
        }
        Ok(())
    }

    pub fn log(&mut self, kind: &str, detail: &str) {
        if self.catalog.settings.activity_log {
            self.catalog.log.push(Event { at: now(), kind: kind.into(), detail: detail.into() });
            self.catalog.trim_log();
        }
    }

    // ---------- objects ----------

    pub fn object_path(&self, id: &[u8; 16]) -> PathBuf {
        object_path(&self.dir, id)
    }

    fn store(&self, cipher: Cipher, source: impl Read, progress: Progress) -> Result<Version> {
        let id: [u8; 16] = random();
        let key = Key::random();
        let path = self.object_path(&id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = AtomicFile::new(&path)?;
        let mut source = Tracked { inner: source, hash: Sha256::new(), count: 0, progress };
        encrypt(cipher, &key, &context("object", &id), &mut source, out.file()).map_err(cancelled_or)?;
        out.commit()?;
        Ok(Version {
            object: id,
            key,
            size: source.count,
            sha256: source.hash.finalize().into(),
            mtime: 0,
            mode: 0,
            added: now(),
            text: None,
        })
    }

    /// Encrypts `source` into a new object. The caller adds the version to the catalog.
    pub fn write_object(&self, source: impl Read, progress: Progress) -> Result<Version> {
        self.store(self.header.cipher, source, progress)
    }

    /// Decrypts an object into `sink`. Keep the output only if this succeeds.
    pub fn read_object(&self, version: &Version, sink: impl Write, progress: Progress) -> Result<()> {
        let file = open_object(&self.object_path(&version.object))?;
        let mut sink = HashingWriter { inner: sink, hash: Sha256::new(), progress };
        let n = decrypt(&version.key, &context("object", &version.object), file, &mut sink).map_err(cancelled_or)?;
        if n != version.size || <[u8; 32]>::from(sink.hash.finalize()) != version.sha256 {
            return Err(Error::Corrupt("a stored file does not match its record".into()));
        }
        Ok(())
    }

    /// Seekable access to an object, for previews and mounted drives.
    pub fn open_object(&self, version: &Version) -> Result<SealedReader<File>> {
        open_sealed(&self.object_path(&version.object), version)
    }

    /// Removes objects no longer referenced, from the given candidates.
    pub fn delete_unreferenced(&self, candidates: impl IntoIterator<Item = [u8; 16]>) {
        let live: HashSet<[u8; 16]> = self.catalog.versions().map(|v| v.object).collect();
        for id in candidates {
            if !live.contains(&id) {
                let _ = fs::remove_file(self.object_path(&id));
            }
        }
    }

    // ---------- keys ----------

    fn write_header(&self) -> Result<()> {
        Ok(write_private(&self.dir.join(HEADER_FILE), &self.header.encode(&self.master)?)?)
    }

    /// Takes a newer header, already verified against this vault's key, from a synced copy.
    pub(crate) fn adopt_header(&mut self, bytes: &[u8], header: Header) -> Result<()> {
        write_private(&self.dir.join(HEADER_FILE), bytes)?;
        self.header = header;
        Ok(())
    }

    /// Whether this snapshot has already been taken into account.
    pub(crate) fn knows(&self, snapshot: &str) -> bool {
        self.seen.contains(snapshot) || self.catalog.ancestors.iter().any(|a| a == snapshot)
    }

    fn replace_header(&mut self, mut header: Header) -> Result<()> {
        // Strictly later than the one replaced, even within the same millisecond or clock skew.
        header.modified = now().max(self.header.modified + 1);
        let old = std::mem::replace(&mut self.header, header);
        if let Err(e) = self.write_header() {
            self.header = old;
            return Err(e);
        }
        Ok(())
    }

    /// Re-authentication: do these factors open this vault?
    pub fn verify(&self, kind: SlotKind, factors: &Factors) -> bool {
        unwrap_any(&self.header, kind, factors).is_ok_and(|k| k == self.master)
    }

    /// Replaces the master password (and keyfile requirement). Stored data is not re-encrypted.
    pub fn change_password(&mut self, password: &[u8], keyfile: Option<&Key>, kdf: Kdf, hardware: Option<(&Key, Vec<u8>)>) -> Result<()> {
        self.refresh()?;
        if password.is_empty() {
            return Err(Error::invalid("a master password is required"));
        }
        let mut factors = Factors::password(password).with_keyfile(keyfile);
        let mut extra = Vec::new();
        if let Some((secret, credential)) = hardware {
            factors.hardware = Some(secret);
            extra = credential;
        }
        let slot = Slot::new(SlotKind::Password, "Master password", Some(kdf), self.header.cipher, &factors, extra, &self.master, now())?;
        let mut header = self.header.clone();
        header.slots.retain(|s| s.kind != SlotKind::Password);
        header.slots.insert(0, slot);
        self.replace_header(header)?;
        self.log("security-change", "master password changed");
        self.save()
    }

    /// Creates a new recovery code, revoking any earlier one for this vault.
    pub fn new_recovery(&mut self) -> Result<Zeroizing<String>> {
        self.refresh()?;
        let (code, secret) = new_recovery_code();
        let slot = Slot::new(
            SlotKind::Recovery,
            "Recovery key",
            None,
            self.header.cipher,
            &Factors::secret(&secret),
            Vec::new(),
            &self.master,
            now(),
        )?;
        let mut header = self.header.clone();
        header.slots.retain(|s| s.kind != SlotKind::Recovery);
        header.slots.push(slot);
        self.replace_header(header)?;
        self.log("security-change", "recovery key created");
        self.save()?;
        Ok(code)
    }

    /// Adds an unlock method backed by a high-entropy secret.
    pub fn add_secret_slot(&mut self, kind: SlotKind, label: &str, secret: &Key, extra: Vec<u8>) -> Result<[u8; 16]> {
        self.refresh()?;
        if kind == SlotKind::Password {
            return Err(Error::invalid("use change_password"));
        }
        let slot = Slot::new(kind, label, None, self.header.cipher, &Factors::secret(secret), extra, &self.master, now())?;
        let id = slot.id;
        let mut header = self.header.clone();
        header.slots.push(slot);
        self.replace_header(header)?;
        self.log("security-change", &format!("unlock method added: {label}"));
        self.save()?;
        Ok(id)
    }

    pub fn remove_slot(&mut self, id: &[u8; 16]) -> Result<()> {
        self.refresh()?;
        let mut header = self.header.clone();
        let index = header.slots.iter().position(|s| &s.id == id).ok_or(Error::NotFound("unlock method"))?;
        if header.slots[index].kind == SlotKind::Password {
            return Err(Error::invalid("the master password cannot be removed"));
        }
        let removed = header.slots.remove(index);
        self.replace_header(header)?;
        self.log("security-change", &format!("unlock method removed: {}", removed.label));
        self.save()
    }

    /// Full key rotation: a new master key, and every file re-encrypted (optionally with a new
    /// cipher). Unlock methods other than the password are dropped; a new recovery code is
    /// returned if there was one. Take a backup first. Interrupting it leaves the vault as before.
    pub fn rotate(
        &mut self,
        password: &[u8],
        keyfile: Option<&Key>,
        kdf: Kdf,
        cipher: Cipher,
        progress: Progress,
    ) -> Result<Option<Zeroizing<String>>> {
        self.refresh()?;
        let master = Key::random();
        let t = now();
        let mut slots = vec![Slot::new(
            SlotKind::Password,
            "Master password",
            Some(kdf),
            cipher,
            &Factors::password(password).with_keyfile(keyfile),
            Vec::new(),
            &master,
            t,
        )?];
        let mut code = None;
        if self.header.slots.iter().any(|s| s.kind == SlotKind::Recovery) {
            let (text, secret) = new_recovery_code();
            slots.push(Slot::new(SlotKind::Recovery, "Recovery key", None, cipher, &Factors::secret(&secret), Vec::new(), &master, t)?);
            code = Some(text);
        }
        let header = Header { format: 1, vault_id: self.header.vault_id, cipher, created: self.header.created, modified: t, slots };

        let old_catalog = self.catalog.clone();
        let mut moved: BTreeMap<[u8; 16], Version> = BTreeMap::new();
        let result = (|| -> Result<()> {
            for old in old_catalog.versions() {
                if moved.contains_key(&old.object) {
                    continue;
                }
                let source = self.open_object(old)?;
                let mut new = self.store(cipher, source, progress)?;
                if new.sha256 != old.sha256 {
                    return Err(Error::Corrupt("a stored file does not match its record".into()));
                }
                (new.added, new.mtime, new.mode, new.text) = (old.added, old.mtime, old.mode, old.text.clone());
                moved.insert(old.object, new);
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.delete_unreferenced(moved.values().map(|v| v.object));
            return Err(e);
        }

        let mut catalog = old_catalog.clone();
        replace_versions(&mut catalog, &moved);
        catalog.ancestors = self.seen.iter().cloned().collect();
        let plain = Zeroizing::new(serde_json::to_vec(&catalog)?);
        let sealed = seal(cipher, &master, &context("catalog", &header.vault_id), &plain)?;
        let pending = self.dir.join("catalog").join(PENDING);
        write_private(&pending, &sealed)?;
        let old_snapshots = self.snapshot_names()?;

        // The single atomic step that switches the vault to the new key.
        write_private(&self.dir.join(HEADER_FILE), &header.encode(&master)?)?;
        let name = snapshot_name(self.generation + 1, &self.device);
        fs::rename(&pending, self.dir.join("catalog").join(&name))?;
        self.header = header;
        self.master = master;
        self.catalog = catalog;
        self.generation += 1;
        self.seen = BTreeSet::from([name]);
        for old in old_snapshots {
            let _ = fs::remove_file(self.dir.join("catalog").join(old));
        }
        self.delete_unreferenced(moved.keys().copied());
        self.log("security-change", &format!("keys rotated, cipher {}", cipher.name()));
        self.save()?;
        Ok(code)
    }

    // ---------- integrity ----------

    /// Reads and authenticates everything. Changes nothing.
    pub fn check(&self, progress: Progress) -> Result<Report> {
        let mut report = Report::default();
        let mut live = HashSet::new();
        for version in self.catalog.versions() {
            if !live.insert(version.object) {
                continue;
            }
            report.objects += 1;
            let id = hex::encode(version.object);
            if !self.object_path(&version.object).exists() {
                report.missing.push(id);
                continue;
            }
            match self.read_object(version, io::sink(), progress) {
                Ok(()) => {}
                Err(Error::Cancelled) => return Err(Error::Cancelled),
                Err(_) => report.corrupt.push(id),
            }
        }
        for name in self.snapshot_names()? {
            if self.read_snapshot(&self.dir.join("catalog").join(&name)).is_err() {
                report.damaged_snapshots.push(name);
            }
        }
        for shard in fs::read_dir(self.dir.join("objects"))?.flatten() {
            for entry in fs::read_dir(shard.path()).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    report.interrupted.push(name);
                } else if !<[u8; 16] as hex::FromHex>::from_hex(&name).is_ok_and(|id| live.contains(&id)) {
                    report.unreferenced.push(name);
                }
            }
        }
        Ok(report)
    }

    /// Total encrypted size of the objects on disk.
    pub fn disk_usage(&self) -> u64 {
        let live: HashSet<[u8; 16]> = self.catalog.versions().map(|v| v.object).collect();
        live.iter().filter_map(|id| fs::metadata(self.object_path(id)).ok()).map(|m| m.len()).sum()
    }
}

/// Result of an integrity check. Identifiers only: no names or contents.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Report {
    pub objects: u64,
    pub missing: Vec<String>,
    pub corrupt: Vec<String>,
    pub damaged_snapshots: Vec<String>,
    /// Half-written files from an interrupted operation.
    pub interrupted: Vec<String>,
    pub unreferenced: Vec<String>,
}

impl Report {
    pub fn is_healthy(&self) -> bool {
        self.missing.is_empty() && self.corrupt.is_empty() && self.damaged_snapshots.is_empty()
    }
}

/// Reads an object file at `path` as the version describes it.
pub(crate) fn open_sealed(path: &Path, version: &Version) -> Result<SealedReader<File>> {
    let file = open_object(path)?;
    let len = file.metadata()?.len();
    Ok(SealedReader::new(file, 0, len, &version.key, &context("object", &version.object))?)
}

pub(crate) fn object_path(dir: &Path, id: &[u8; 16]) -> PathBuf {
    let name = hex::encode(id);
    dir.join("objects").join(&name[..2]).join(name)
}

fn open_object(path: &Path) -> Result<File> {
    File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::NotFound("an encrypted file"),
        _ => e.into(),
    })
}

fn unwrap_any(header: &Header, kind: SlotKind, factors: &Factors) -> Result<Key> {
    let mut result = Err(Error::Crypto(simple_vault_crypto::Error::Auth));
    for slot in header.slots.iter().filter(|s| s.kind == kind) {
        match slot.unwrap(factors) {
            Ok(key) => return Ok(key),
            Err(e) => result = Err(e.into()),
        }
    }
    result
}

fn replace_versions(catalog: &mut Catalog, moved: &BTreeMap<[u8; 16], Version>) {
    let swap = |v: &mut Version| {
        if let Some(new) = moved.get(&v.object) {
            *v = new.clone();
        }
    };
    for node in catalog.nodes.values_mut() {
        if let crate::model::NodeData::File { versions } = &mut node.data {
            versions.iter_mut().for_each(swap);
        }
    }
    for item in catalog.items.values_mut() {
        item.attachments.iter_mut().for_each(|a| swap(&mut a.version));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::{Item, Meta, Node, NodeData};
    use simple_vault_crypto::parse_recovery_code;

    pub const KDF: Kdf = Kdf::Argon2id { m_kib: 19 * 1024, t: 2, p: 1 };

    pub fn options() -> CreateOptions<'static> {
        CreateOptions { cipher: Cipher::Aes256Gcm, kdf: KDF, keyfile: None, recovery: true }
    }

    pub fn open_pw(dir: &Path, pw: &str) -> Result<Vault> {
        Vault::unlock(dir, SlotKind::Password, &Factors::password(pw.as_bytes()), "aaaaaaaa")
    }

    fn add_item(v: &mut Vault, title: &str) {
        let item = Item { meta: Meta::new(), title: title.into(), ..Default::default() };
        v.catalog.items.insert(item.meta.id, item);
        v.save().unwrap();
    }

    fn add_file(v: &mut Vault, data: &[u8]) -> Version {
        let version = v.write_object(data, &mut no_progress()).unwrap();
        let node = Node {
            meta: Meta::new(),
            parent: None,
            name: "private-name.txt".into(),
            description: String::new(),
            data: NodeData::File { versions: vec![version.clone()] },
        };
        v.catalog.nodes.insert(node.meta.id, node);
        v.save().unwrap();
        version
    }

    fn titles(v: &Vault) -> Vec<String> {
        let mut t: Vec<_> = v.catalog.items.values().map(|i| i.title.clone()).collect();
        t.sort();
        t
    }

    fn all_bytes(dir: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        for e in fs::read_dir(dir).unwrap().flatten() {
            out.extend(e.file_name().to_string_lossy().bytes());
            if e.path().is_dir() {
                out.extend(all_bytes(&e.path()));
            } else {
                out.extend(fs::read(e.path()).unwrap());
            }
        }
        out
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    #[test]
    fn create_lock_unlock_and_nothing_private_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Personal");
        let (mut v, code) = Vault::create(&dir, b"master pw", &options(), "aaaaaaaa").unwrap();
        add_item(&mut v, "my secret title");
        add_file(&mut v, b"private file contents");
        drop(v);
        let raw = all_bytes(&dir);
        for needle in ["my secret title", "private file contents", "private-name", "master pw"] {
            assert!(!contains(&raw, needle), "{needle} leaked");
        }
        assert!(matches!(open_pw(&dir, "wrong").err().unwrap().code(), "auth"));
        assert_eq!(titles(&open_pw(&dir, "master pw").unwrap()), ["my secret title"]);
        // The recovery code opens it too.
        let secret = parse_recovery_code(&code.unwrap()).unwrap();
        let v = Vault::unlock(&dir, SlotKind::Recovery, &Factors::secret(&secret), "aaaaaaaa").unwrap();
        assert_eq!(titles(&v), ["my secret title"]);
    }

    #[test]
    fn only_one_opener_at_a_time_and_no_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let (v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        assert!(matches!(open_pw(tmp.path(), "pw"), Err(Error::Busy)));
        drop(v);
        assert!(Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").is_err());
    }

    #[test]
    fn password_change_rewraps_without_touching_data() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"old", &options(), "aaaaaaaa").unwrap();
        let version = add_file(&mut v, b"data");
        let before = fs::read(v.object_path(&version.object)).unwrap();
        v.change_password(b"new", None, KDF, None).unwrap();
        assert!(v.verify(SlotKind::Password, &Factors::password(b"new")));
        assert!(!v.verify(SlotKind::Password, &Factors::password(b"old")));
        assert_eq!(fs::read(v.object_path(&version.object)).unwrap(), before);
        drop(v);
        assert!(open_pw(tmp.path(), "old").is_err());
        assert!(open_pw(tmp.path(), "new").is_ok());
    }

    #[test]
    fn rotation_replaces_every_key_and_the_cipher() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, old_code) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        let version = add_file(&mut v, b"rotate me");
        let old_master = v.master().clone();
        let code = v.rotate(b"pw", None, KDF, Cipher::XChaCha20Poly1305, &mut no_progress()).unwrap();
        assert!(*v.master() != old_master);
        assert_ne!(code.unwrap(), old_code.unwrap());
        assert!(!v.object_path(&version.object).exists());
        drop(v);
        let v = open_pw(tmp.path(), "pw").unwrap();
        assert!(v.warnings.is_empty());
        assert_eq!(v.header().cipher, Cipher::XChaCha20Poly1305);
        let mut out = Vec::new();
        v.read_object(v.catalog.versions().next().unwrap(), &mut out, &mut no_progress()).unwrap();
        assert_eq!(out, b"rotate me");
        assert!(v.check(&mut no_progress()).unwrap().is_healthy());
    }

    #[test]
    fn cancelled_rotation_leaves_the_vault_as_it_was() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        add_file(&mut v, b"keep me");
        let mut stop = |_: u64| false;
        assert!(matches!(v.rotate(b"pw", None, KDF, Cipher::Aes256Gcm, &mut stop), Err(Error::Cancelled)));
        drop(v);
        let v = open_pw(tmp.path(), "pw").unwrap();
        let report = v.check(&mut no_progress()).unwrap();
        assert!(report.is_healthy() && report.unreferenced.is_empty() && report.interrupted.is_empty());
    }

    #[test]
    fn a_damaged_latest_snapshot_falls_back_and_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        add_item(&mut v, "first");
        add_item(&mut v, "second");
        let latest = tmp.path().join("catalog").join(v.snapshot_names().unwrap().pop().unwrap());
        drop(v);
        let mut bytes = fs::read(&latest).unwrap();
        let n = bytes.len() - 1;
        bytes[n] ^= 1;
        fs::write(&latest, bytes).unwrap();
        let v = open_pw(tmp.path(), "pw").unwrap();
        assert_eq!(titles(&v), ["first"]);
        assert_eq!(v.warnings.len(), 1);
        assert!(!v.check(&mut no_progress()).unwrap().is_healthy());
        assert!(latest.exists());
    }

    #[test]
    fn formats_from_a_newer_version_are_refused_not_guessed_at() {
        let tmp = tempfile::tempdir().unwrap();
        let (v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        drop(v);
        let path = tmp.path().join(HEADER_FILE);
        let mut bytes = fs::read(&path).unwrap();
        let at = bytes.windows(10).position(|w| w == br#""format":1"#).unwrap() + 9;
        bytes[at] = b'2';
        fs::write(&path, &bytes).unwrap();
        let error = read_header(tmp.path()).map(drop).unwrap_err();
        assert!(error.to_string().contains("newer version"), "{error}");

        let newer = format!(r#"{{"format":{}}}"#, CATALOG_FORMAT + 1);
        assert!(decode_catalog(newer.as_bytes()).unwrap_err().to_string().contains("newer version"));
    }

    #[test]
    fn tampered_header_and_objects_are_detected() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(tmp.path(), b"pw", &options(), "aaaaaaaa").unwrap();
        let version = add_file(&mut v, b"bytes that matter");
        let path = v.object_path(&version.object);
        let mut bytes = fs::read(&path).unwrap();
        bytes.pop();
        fs::write(&path, bytes).unwrap();
        assert!(v.read_object(&version, io::sink(), &mut no_progress()).is_err());
        assert_eq!(v.check(&mut no_progress()).unwrap().corrupt.len(), 1);
        drop(v);
        // Change a header field that unlocking itself does not depend on.
        let header = tmp.path().join(HEADER_FILE);
        let text = fs::read(&header).unwrap();
        let at = text.windows(10).position(|w| w == b"\"created\":").unwrap() + 10;
        let mut altered = text.clone();
        altered[at] = if altered[at] == b'1' { b'2' } else { b'1' };
        fs::write(&header, altered).unwrap();
        assert_eq!(open_pw(tmp.path(), "pw").err().unwrap().code(), "corrupt");
    }

    /// Settings copied to a second computer, or a cloned disk, give two computers one device ID.
    #[test]
    fn computers_sharing_a_device_id_do_not_overwrite_each_other() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        let (mut v, _) = Vault::create(&a, b"pw", &options(), "aaaaaaaa").unwrap();
        add_item(&mut v, "shared");
        drop(v);
        copy_tree(&a, &b);
        add_item(&mut open_pw(&a, "pw").unwrap(), "from a");
        add_item(&mut open_pw(&b, "pw").unwrap(), "from b");
        // A sync tool delivers b's snapshots into a: no name may already be taken there.
        for e in fs::read_dir(b.join("catalog")).unwrap().flatten() {
            let to = a.join("catalog").join(e.file_name());
            if !to.exists() {
                fs::copy(e.path(), to).unwrap();
            }
        }
        assert_eq!(titles(&open_pw(&a, "pw").unwrap()), ["from a", "from b", "shared"]);
    }

    #[test]
    fn two_devices_editing_copies_are_merged() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        let (mut v, _) = Vault::create(&a, b"pw", &options(), "aaaaaaaa").unwrap();
        add_item(&mut v, "shared");
        drop(v);
        copy_tree(&a, &b);
        let mut va = open_pw(&a, "pw").unwrap();
        add_item(&mut va, "from a");
        let mut vb = Vault::unlock(&b, SlotKind::Password, &Factors::password(b"pw"), "bbbbbbbb").unwrap();
        add_item(&mut vb, "from b");
        drop((va, vb));
        // A sync tool delivers b's snapshots into a.
        for e in fs::read_dir(b.join("catalog")).unwrap().flatten() {
            let to = a.join("catalog").join(e.file_name());
            if !to.exists() {
                fs::copy(e.path(), to).unwrap();
            }
        }
        assert_eq!(titles(&open_pw(&a, "pw").unwrap()), ["from a", "from b", "shared"]);
    }

    pub fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap().flatten() {
            if e.path().is_dir() {
                copy_tree(&e.path(), &to.join(e.file_name()));
            } else {
                fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    }
}
