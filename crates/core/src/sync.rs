//! Two-way synchronisation of an open vault with remote storage that can only list, read, write
//! and delete files. Everything stored there is already encrypted and authenticated, so the
//! server is trusted to keep files and nothing else.
//!
//! Remote names are the vault folder's own: `vault.svault`, `catalog/<name>`,
//! `objects/<aa>/<id>`. Objects are written before the saved state that refers to them, and a
//! downloaded state counts only once every object it refers to has arrived and checked out.
// ponytail: objects are never deleted from the remote (another computer may be about to refer to
// them), so purged files keep taking space there until it is replaced with an empty folder.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::crypto::{Factors, SlotKind};
use crate::model::{Catalog, Version};
use crate::paths::{AtomicFile, private_dir, write_private};
use crate::vault::{HEADER_FILE, Header, Progress, Vault, decode_snapshot, snapshot_generation, unlock_header};
use crate::{Error, Result};

const MAX_HEADER_FILE: u64 = 1 << 20;
const MAX_SNAPSHOT: u64 = 256 << 20;

pub trait Remote {
    /// Names and sizes of the files directly inside `folder`; empty if there is no such folder.
    fn list(&mut self, folder: &str) -> Result<Vec<(String, u64)>>;
    /// Writes the file into `into`, refusing more than `limit` bytes. `false` if there is none.
    fn get(&mut self, name: &str, into: &mut dyn Write, limit: u64) -> Result<bool>;
    /// Stores `size` bytes read from `from`, replacing the file if it exists.
    fn put(&mut self, name: &str, from: &mut dyn Read, size: u64) -> Result<()>;
    /// Succeeds if the file is already gone.
    fn delete(&mut self, name: &str) -> Result<()>;
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub downloaded: u32,
    pub uploaded: u32,
    /// Another computer's changes that could not be fetched completely; they will be retried.
    pub incomplete: u32,
}

/// A transfer that stops part way once `progress` says to: above all, when the vault is locked.
struct Watched<'a, T> {
    inner: T,
    progress: Progress<'a>,
}

impl<T> Watched<'_, T> {
    fn check(&mut self) -> io::Result<()> {
        if (self.progress)(0) { Ok(()) } else { Err(io::Error::other("cancelled")) }
    }
}

impl<T: Read> Read for Watched<'_, T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.read(buffer)
    }
}

impl<T: Write> Write for Watched<'_, T> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn stopped(progress: Progress) -> Result<()> {
    if progress(0) { Ok(()) } else { Err(Error::Cancelled) }
}

fn fetch(remote: &mut dyn Remote, name: &str, limit: u64, progress: Progress) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    let found = remote.get(name, &mut Watched { inner: &mut bytes, progress: &mut *progress }, limit);
    stopped(progress)?;
    Ok(found?.then_some(bytes))
}

fn upload(remote: &mut dyn Remote, name: &str, path: &Path, progress: Progress) -> Result<()> {
    let file = fs::File::open(path)?;
    let size = file.metadata()?.len();
    let sent = remote.put(name, &mut Watched { inner: file, progress: &mut *progress }, size);
    stopped(progress)?;
    sent
}

/// The remote's header, if it belongs to this vault and this key.
fn verified(bytes: &[u8], vault: &Vault) -> Result<Header> {
    let header = Header::parse(bytes)?;
    if header.vault_id != vault.header().vault_id {
        return Err(Error::invalid("that remote folder holds a different vault"));
    }
    header.verify(bytes, vault.master()).map_err(|_| {
        Error::invalid("the remote copy uses other keys (they were rotated). Nothing was sent; choose an empty remote folder to sync again")
    })?;
    Ok(header)
}

fn object_name(version: &Version) -> (String, String) {
    let id = hex::encode(version.object);
    (format!("objects/{}", &id[..2]), id)
}

/// Fetches one object, keeping it only if it decrypts to what the record says.
fn download_object(dir: &Path, remote: &mut dyn Remote, version: &Version, progress: Progress) -> Result<bool> {
    let target = crate::vault::object_path(dir, &version.object);
    if target.exists() {
        return Ok(false);
    }
    private_dir(target.parent().ok_or(Error::NotFound("the objects folder"))?)?;
    let mut out = AtomicFile::new(&target)?;
    let (folder, name) = object_name(version);
    // Sealing adds a tag per chunk and a short header: far less than a sixteenth.
    let limit = version.size + version.size / 16 + 4096;
    let found = remote.get(&format!("{folder}/{name}"), &mut Watched { inner: out.file(), progress: &mut *progress }, limit);
    stopped(progress)?;
    if !found? {
        return Err(Error::NotFound("a file on the remote"));
    }
    out.file().flush()?;
    let tmp = out.path().to_path_buf();
    let mut reader = crate::vault::open_sealed(&tmp, version)?;
    let (mut hash, mut buffer, mut size) = (Sha256::new(), vec![0; 1 << 16], 0u64);
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        size += n as u64;
        if !progress(n as u64) {
            return Err(Error::Cancelled);
        }
    }
    if size != version.size || <[u8; 32]>::from(hash.finalize()) != version.sha256 {
        return Err(Error::Corrupt("a file on the remote is not what it should be".into()));
    }
    out.commit()?;
    Ok(true)
}

/// Brings the vault and the remote to the same state.
pub fn sync(vault: &mut Vault, remote: &mut dyn Remote, progress: Progress) -> Result<Report> {
    let mut report = Report::default();
    if vault.refresh()? {
        vault.save()?;
    }

    // Nothing is sent or taken until the remote proves to be this vault under this key.
    let their_bytes = fetch(remote, HEADER_FILE, MAX_HEADER_FILE, progress)?;
    let their_header = their_bytes.as_deref().map(|b| verified(b, vault)).transpose()?;
    let listing: Vec<String> = remote.list("catalog")?.into_iter().map(|(n, _)| n).filter(|n| snapshot_generation(n).is_some()).collect();
    // A header is written last, so snapshots without one are an unfinished first upload of
    // this vault, or someone else's: the latter fail to decrypt below and are left alone.
    if their_header.is_none()
        && !listing.is_empty()
        && !listing.iter().any(|n| {
            fetch(remote, &format!("catalog/{n}"), MAX_SNAPSHOT, progress)
                .is_ok_and(|b| b.is_some_and(|b| decode_snapshot(vault.master(), &vault.header().vault_id, &b).is_ok()))
        })
    {
        stopped(progress)?;
        return Err(Error::invalid("that remote folder holds other data; use an empty folder"));
    }

    // ---------- down ----------
    let mine = vault.latest_snapshot()?;
    let mut arrived: Vec<Catalog> = Vec::new();
    for name in listing.iter().filter(|n| !vault.knows(n)).cloned().collect::<Vec<_>>() {
        let Some(bytes) = fetch(remote, &format!("catalog/{name}"), MAX_SNAPSHOT, progress)? else { continue };
        let Ok(catalog) = decode_snapshot(vault.master(), &vault.header().vault_id, &bytes) else {
            report.incomplete += 1;
            continue;
        };
        let mut complete = true;
        for version in catalog.versions() {
            match download_object(vault.dir(), remote, version, progress) {
                Ok(true) => report.downloaded += 1,
                Ok(false) => {}
                Err(Error::NotFound(_) | Error::Corrupt(_) | Error::Crypto(_)) => complete = false,
                Err(e) => return Err(e),
            }
        }
        if !complete {
            report.incomplete += 1;
            continue;
        }
        write_private(&vault.dir().join("catalog").join(&name), &bytes)?;
        report.downloaded += 1;
        arrived.push(catalog);
    }
    if let (Some(bytes), Some(header)) = (&their_bytes, &their_header)
        && header.modified > vault.header().modified
    {
        vault.adopt_header(bytes, header.clone())?;
        report.downloaded += 1;
    }
    vault.refresh()?;
    // Save a combined state only if there is something to combine; if one arrived state already
    // includes everything here, saving would just bounce a copy back and forth.
    if !arrived.is_empty() && !(arrived.len() == 1 && arrived[0].ancestors.contains(&mine)) {
        vault.save()?;
    }

    // ---------- up ----------
    let latest = vault.latest_snapshot()?;
    if !listing.contains(&latest) {
        let mut shards: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        let mut sent = HashSet::new();
        for version in vault.catalog.versions() {
            if !sent.insert(version.object) {
                continue;
            }
            let (folder, name) = object_name(version);
            if !shards.contains_key(&folder) {
                let files = remote.list(&folder)?.into_iter().collect();
                shards.insert(folder.clone(), files);
            }
            let path = vault.object_path(&version.object);
            let size = fs::metadata(&path)?.len();
            // A different size is a cut-off earlier upload.
            if shards[&folder].get(&name) != Some(&size) {
                upload(remote, &format!("{folder}/{name}"), &path, progress)?;
                report.uploaded += 1;
                if !progress(version.size) {
                    return Err(Error::Cancelled);
                }
            }
        }
        upload(remote, &format!("catalog/{latest}"), &vault.dir().join("catalog").join(&latest), progress)?;
        report.uploaded += 1;
    }
    for name in listing.iter().filter(|n| **n != latest && vault.catalog.ancestors.contains(n)) {
        remote.delete(&format!("catalog/{name}"))?;
    }
    if their_header.is_none_or(|h| vault.header().modified > h.modified) {
        upload(remote, HEADER_FILE, &vault.dir().join(HEADER_FILE), progress)?;
        report.uploaded += 1;
    }
    Ok(report)
}

/// Sets up this computer's copy of a vault that is on the remote, in a new or empty folder.
pub fn download(remote: &mut dyn Remote, dir: &Path, factors: &Factors, device: &str, progress: Progress) -> Result<Vault> {
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        return Err(Error::invalid("choose a new or empty folder"));
    }
    let bytes = fetch(remote, HEADER_FILE, MAX_HEADER_FILE, progress)?.ok_or(Error::NotFound("a vault in that remote folder"))?;
    let (header, master) = unlock_header(&bytes, SlotKind::Password, factors)?;
    private_dir(&dir.join("catalog"))?;
    private_dir(&dir.join("objects"))?;
    let result = (|| -> Result<Vault> {
        for (name, _) in remote.list("catalog")? {
            if snapshot_generation(&name).is_none() {
                continue;
            }
            let Some(snapshot) = fetch(remote, &format!("catalog/{name}"), MAX_SNAPSHOT, progress)? else { continue };
            let Ok(catalog) = decode_snapshot(&master, &header.vault_id, &snapshot) else { continue };
            for version in catalog.versions() {
                download_object(dir, remote, version, progress)?;
            }
            write_private(&dir.join("catalog").join(&name), &snapshot)?;
        }
        write_private(&dir.join(HEADER_FILE), &bytes)?;
        Vault::unlock(dir, SlotKind::Password, factors, device)
    })();
    if result.is_err() {
        // The folder was empty when we started: remove only what this made.
        let _ = fs::remove_dir_all(dir.join("catalog"));
        let _ = fs::remove_dir_all(dir.join("objects"));
        let _ = fs::remove_file(dir.join(HEADER_FILE));
    }
    result
}

/// Lets `io::copy` stop a server that sends more than it should.
pub fn copy_limited(from: impl Read, into: &mut dyn Write, limit: u64) -> Result<()> {
    if io::copy(&mut from.take(limit + 1), into)? > limit {
        return Err(Error::Corrupt("the remote sent more than expected".into()));
    }
    Ok(())
}
