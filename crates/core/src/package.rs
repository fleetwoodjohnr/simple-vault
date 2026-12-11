//! Portable encrypted packages (`.svpack`, `.svfile`). Format in FILE_FORMAT.md.
//! A package needs only its own password (and keyfile): no vault, no account.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use simple_vault_crypto::{Cipher, Factors, Kdf, Key, SealedReader, Slot, SlotKind, decrypt, encrypt, random, seal};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::paths::AtomicFile;
use crate::vault::{Progress, Vault};
use crate::{Error, Result, now, safe};

const MAGIC: &[u8; 8] = b"SVPACK1\n";
const END: &[u8; 8] = b"SVPKEND1";
const TRAILER: u64 = 24;
const MAX_HEADER: u32 = 1 << 16;
const MAX_INDEX: u64 = 256 << 20;
const MAX_ENTRIES: usize = 1_000_000;
const MAX_VOLUMES: u32 = 9999;
const MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Compression {
    #[default]
    None,
    Zstd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A collection of files and folders.
    Pack,
    /// A single encrypted file.
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub format: u32,
    pub kind: Kind,
    pub cipher: Cipher,
    #[serde(with = "hex::serde")]
    pub package_id: [u8; 16],
    pub slots: Vec<Slot>,
    pub compression: Compression,
}

impl Header {
    pub fn needs_keyfile(&self) -> bool {
        self.slots.iter().any(|s| s.keyfile)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub dir: bool,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub mode: u32,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    length: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<Key>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Index {
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
pub struct EntryInfo {
    pub index: usize,
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub mtime: i64,
}

type Opener<'a> = Box<dyn Fn() -> Result<Box<dyn Read + 'a>> + 'a>;

/// Something to put into a package.
pub struct Source<'a> {
    pub path: String,
    pub mtime: i64,
    pub mode: u32,
    /// `None` for a folder.
    pub open: Option<Opener<'a>>,
}

fn mtime_of(meta: &fs::Metadata) -> i64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64)
}

/// Collects files and folders from disk. Symbolic links and special files are skipped and
/// listed in the second value.
pub fn sources_from_disk(paths: &[PathBuf]) -> Result<(Vec<Source<'static>>, Vec<String>)> {
    fn walk(path: &Path, rel: String, depth: usize, out: &mut Vec<Source<'static>>, skipped: &mut Vec<String>) -> Result<()> {
        let meta = fs::symlink_metadata(path)?;
        #[cfg(unix)]
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
        #[cfg(not(unix))]
        let mode = 0;
        if meta.is_symlink() || !(meta.is_dir() || meta.is_file()) || depth > MAX_DEPTH {
            skipped.push(path.display().to_string());
        } else if meta.is_dir() {
            out.push(Source { path: rel.clone(), mtime: mtime_of(&meta), mode, open: None });
            let mut children: Vec<PathBuf> = fs::read_dir(path)?.map(|e| e.map(|e| e.path())).collect::<io::Result<_>>()?;
            children.sort();
            for child in children {
                match child.file_name().and_then(|n| n.to_str()).filter(|n| safe::name(n).is_ok()) {
                    Some(name) => walk(&child, format!("{rel}/{name}"), depth + 1, out, skipped)?,
                    None => skipped.push(child.display().to_string()),
                }
            }
        } else {
            let source = path.to_path_buf();
            out.push(Source {
                path: rel,
                mtime: mtime_of(&meta),
                mode,
                open: Some(Box::new(move || Ok(Box::new(File::open(&source)?) as Box<dyn Read>))),
            });
        }
        Ok(())
    }

    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut roots = HashSet::new();
    for path in paths {
        let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| Error::invalid("a selected path has no usable name"))?;
        let name = safe::free_name(safe::name(name)?, |n| roots.contains(&n.to_lowercase()));
        roots.insert(name.to_lowercase());
        walk(path, name, 0, &mut out, &mut skipped)?;
    }
    Ok((out, skipped))
}

/// Collects files and folders from an unlocked vault.
pub fn sources_from_vault<'a>(vault: &'a Vault, ids: &[Uuid]) -> Result<Vec<Source<'a>>> {
    let mut paths = std::collections::HashMap::new();
    let mut used = HashSet::new();
    let mut out = Vec::new();
    for id in crate::files::subtree(vault, ids) {
        let node = crate::files::get(vault, &id)?;
        if node.meta.trashed.is_some() {
            continue;
        }
        let parent = node.parent.and_then(|p| paths.get(&p)).filter(|_| !ids.contains(&id));
        if parent.is_none() && !ids.contains(&id) {
            continue;
        }
        let join = |n: &str| parent.map_or_else(|| n.to_string(), |p| format!("{p}/{n}"));
        let name = safe::free_name(&node.name, |n| used.contains(&join(n).to_lowercase()));
        let path = join(&name);
        used.insert(path.to_lowercase());
        let current = node.current();
        out.push(Source {
            path: path.clone(),
            mtime: current.map_or(node.meta.modified, |v| v.mtime),
            mode: current.map_or(0, |v| v.mode),
            open: current.map(|v| Box::new(move || Ok(Box::new(vault.open_object(v)?) as Box<dyn Read + 'a>)) as Opener<'a>),
        });
        paths.insert(id, path);
    }
    Ok(out)
}

pub struct Options<'a> {
    pub password: &'a [u8],
    pub keyfile: Option<&'a Key>,
    pub cipher: Cipher,
    pub kdf: Kdf,
    pub compression: Compression,
    pub kind: Kind,
    /// Cut the package into volumes of this many bytes.
    pub volume_size: Option<u64>,
}

struct Counting<'a, R> {
    inner: R,
    hash: Sha256,
    count: u64,
    progress: Progress<'a>,
}

#[derive(Debug, thiserror::Error)]
#[error("cancelled")]
struct Cancel;

#[derive(Debug, thiserror::Error)]
#[error("a file in the package is larger than it claims")]
struct TooBig;

impl<R: Read> Read for Counting<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.count += n as u64;
        if !(self.progress)(n as u64) {
            return Err(io::Error::other(Cancel));
        }
        Ok(n)
    }
}

/// Enforces the declared size (against decompression bombs) while hashing.
struct Checked<'a, W> {
    inner: W,
    hash: Sha256,
    count: u64,
    limit: u64,
    progress: Progress<'a>,
}

impl<W: Write> Write for Checked<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.count + buf.len() as u64 > self.limit {
            return Err(io::Error::other(TooBig));
        }
        self.inner.write_all(buf)?;
        self.hash.update(buf);
        self.count += buf.len() as u64;
        if !(self.progress)(buf.len() as u64) {
            return Err(io::Error::other(Cancel));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn explain(e: io::Error) -> Error {
    match e.get_ref() {
        Some(inner) if inner.is::<Cancel>() => Error::Cancelled,
        Some(inner) if inner.is::<TooBig>() => Error::Corrupt(TooBig.to_string()),
        _ => e.into(),
    }
}

fn crypto_error(e: simple_vault_crypto::Error) -> Error {
    match e {
        simple_vault_crypto::Error::Io(e) => explain(e),
        e => e.into(),
    }
}

fn entry_context(package_id: &[u8; 16]) -> Vec<u8> {
    [b"entry".as_slice(), package_id].concat()
}

fn index_context(header_block: &[u8]) -> Vec<u8> {
    [b"index".as_slice(), &Sha256::digest(header_block)].concat()
}

fn header_block(header: &Header) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(header)?;
    Ok([MAGIC.as_slice(), &(json.len() as u32).to_be_bytes(), &json].concat())
}

/// Writes entries, then the index and trailer.
struct Writer<'a> {
    out: &'a mut File,
    header: Header,
    master: Key,
    block: Vec<u8>,
    entries: Vec<Entry>,
    paths: HashSet<String>,
}

impl<'a> Writer<'a> {
    fn new(out: &'a mut File, header: Header, master: Key) -> Result<Self> {
        let block = header_block(&header)?;
        out.write_all(&block)?;
        Ok(Writer { out, header, master, block, entries: Vec::new(), paths: HashSet::new() })
    }

    fn position(&mut self) -> Result<u64> {
        Ok(self.out.stream_position()? - self.block.len() as u64)
    }

    fn claim(&mut self, path: &str) -> Result<()> {
        safe::relative(path)?;
        if self.entries.len() >= MAX_ENTRIES || !self.paths.insert(path.to_lowercase()) {
            return Err(Error::invalid("two entries share a name, or there are too many files"));
        }
        Ok(())
    }

    fn add(&mut self, source: &Source, progress: Progress) -> Result<()> {
        self.claim(&source.path)?;
        let mut entry = Entry {
            path: source.path.clone(),
            dir: source.open.is_none(),
            size: 0,
            mtime: source.mtime,
            mode: source.mode,
            offset: 0,
            length: 0,
            key: None,
            sha256: String::new(),
        };
        if let Some(open) = &source.open {
            let key = Key::random();
            entry.offset = self.position()?;
            let mut input = Counting { inner: open()?, hash: Sha256::new(), count: 0, progress };
            let context = entry_context(&self.header.package_id);
            let cipher = self.header.cipher;
            match self.header.compression {
                Compression::None => encrypt(cipher, &key, &context, &mut input, &mut *self.out),
                Compression::Zstd => {
                    let encoder = zstd::stream::read::Encoder::new(&mut input, 3)?;
                    encrypt(cipher, &key, &context, encoder, &mut *self.out)
                }
            }
            .map_err(crypto_error)?;
            entry.length = self.position()? - entry.offset;
            entry.size = input.count;
            entry.sha256 = hex::encode(input.hash.finalize());
            entry.key = Some(key);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Copies an entry's ciphertext from another package without decrypting it. Only valid
    /// within the same package ID, cipher and compression.
    fn copy_raw(&mut self, entry: &Entry, from: &mut Volumes, data_start: u64) -> Result<()> {
        self.claim(&entry.path)?;
        let mut copy = entry.clone();
        if !entry.dir {
            copy.offset = self.position()?;
            from.seek(SeekFrom::Start(data_start + entry.offset))?;
            if io::copy(&mut from.take(entry.length), &mut *self.out)? != entry.length {
                return Err(Error::Corrupt("the package is truncated".into()));
            }
        }
        self.entries.push(copy);
        Ok(())
    }

    fn finish(self) -> Result<()> {
        let index_at = self.out.stream_position()?;
        let plain = Zeroizing::new(serde_json::to_vec(&Index { entries: self.entries })?);
        let sealed = seal(self.header.cipher, &self.master, &index_context(&self.block), &plain)?;
        self.out.write_all(&sealed)?;
        self.out.write_all(&index_at.to_be_bytes())?;
        self.out.write_all(&(sealed.len() as u64).to_be_bytes())?;
        self.out.write_all(END)?;
        Ok(())
    }
}

fn password_slot(options: &Options, master: &Key) -> Result<Slot> {
    if options.password.is_empty() {
        return Err(Error::invalid("the package needs a password"));
    }
    Ok(Slot::new(
        SlotKind::Password,
        "Package password",
        Some(options.kdf),
        options.cipher,
        &Factors::password(options.password).with_keyfile(options.keyfile),
        Vec::new(),
        master,
        now(),
    )?)
}

/// Where volume `n` of a split package lives.
fn volume(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n:03}"));
    PathBuf::from(name)
}

/// Creates a package, then reads it back and verifies every file before reporting success.
/// `output` must not exist.
pub fn create(output: &Path, sources: &[Source], options: &Options, progress: Progress) -> Result<()> {
    if sources.is_empty() {
        return Err(Error::invalid("there is nothing to put in the package"));
    }
    if options.kind == Kind::File && (sources.len() != 1 || sources[0].open.is_none()) {
        return Err(Error::invalid("an encrypted file holds exactly one file"));
    }
    if output.exists() || volume(output, 1).exists() {
        return Err(Error::invalid("a file with that name already exists"));
    }
    if options.volume_size.is_some_and(|v| v < 1 << 20) {
        return Err(Error::invalid("volumes must be at least 1 MiB"));
    }
    let master = Key::random();
    let header = Header {
        format: 1,
        kind: options.kind,
        cipher: options.cipher,
        package_id: random(),
        slots: vec![password_slot(options, &master)?],
        compression: options.compression,
    };
    let mut out = AtomicFile::new(output)?;
    let mut writer = Writer::new(out.file(), header, master)?;
    for source in sources {
        writer.add(source, progress)?;
    }
    writer.finish()?;
    out.commit()?;

    let result = (|| {
        let mut package = Package::open(output, options.password, options.keyfile)?;
        package.verify(progress)?;
        if let Some(size) = options.volume_size {
            drop(package);
            split(output, size)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(output);
    }
    result
}

fn split(path: &Path, size: u64) -> Result<()> {
    let total = fs::metadata(path)?.len();
    let count = total.div_ceil(size);
    if count <= 1 {
        return Ok(());
    }
    if count > u64::from(MAX_VOLUMES) {
        return Err(Error::invalid("that would make too many volumes; choose a larger size"));
    }
    let mut input = File::open(path)?;
    let mut made = Vec::new();
    let result = (|| {
        for n in 1..=count as u32 {
            let target = volume(path, n);
            let mut out = AtomicFile::new(&target)?;
            io::copy(&mut (&mut input).take(size), out.file())?;
            out.commit()?;
            made.push(target);
        }
        Ok::<(), Error>(())
    })();
    match result {
        Ok(()) => Ok(fs::remove_file(path)?),
        Err(e) => {
            made.iter().for_each(|p| drop(fs::remove_file(p)));
            Err(e)
        }
    }
}

/// One file, or its volumes read as one.
pub struct Volumes {
    parts: Vec<(File, u64)>,
    len: u64,
    pos: u64,
}

impl Volumes {
    /// `path` is the package, its first volume, or the package name whose volumes exist.
    pub fn open(path: &Path) -> Result<Volumes> {
        let text = path.to_string_lossy();
        let base = match text.rsplit_once('.') {
            Some((base, n)) if n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()) => Some(PathBuf::from(base)),
            _ if !path.exists() && volume(path, 1).exists() => Some(path.to_path_buf()),
            _ => None,
        };
        let files: Vec<PathBuf> = match &base {
            None => vec![path.to_path_buf()],
            Some(base) => (1..=MAX_VOLUMES).map(|n| volume(base, n)).take_while(|p| p.is_file()).collect(),
        };
        let mut parts = Vec::new();
        let mut len = 0;
        for p in files {
            let file = File::open(&p)?;
            let size = file.metadata()?.len();
            parts.push((file, size));
            len += size;
        }
        if parts.is_empty() {
            return Err(Error::NotFound("the package"));
        }
        Ok(Volumes { parts, len, pos: 0 })
    }
}

impl Read for Volumes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut start = 0;
        for (file, size) in &mut self.parts {
            if self.pos < start + *size {
                file.seek(SeekFrom::Start(self.pos - start))?;
                let want = buf.len().min((start + *size - self.pos) as usize);
                let n = file.read(&mut buf[..want])?;
                self.pos += n as u64;
                return Ok(n);
            }
            start += *size;
        }
        Ok(0)
    }
}

impl Seek for Volumes {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = target.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?;
        Ok(self.pos)
    }
}

fn damaged() -> Error {
    Error::Corrupt("this is not a complete Simple Vault package".into())
}

/// Reads the public header, to learn what is needed to open a package.
pub fn peek(path: &Path) -> Result<Header> {
    let mut file = Volumes::open(path)?;
    Ok(read_header(&mut file)?.0)
}

fn read_header(file: &mut Volumes) -> Result<(Header, Vec<u8>)> {
    file.seek(SeekFrom::Start(0))?;
    let mut fixed = [0u8; 12];
    file.read_exact(&mut fixed).map_err(|_| damaged())?;
    if &fixed[..8] != MAGIC {
        return Err(damaged());
    }
    let len = u32::from_be_bytes(fixed[8..].try_into().map_err(|_| damaged())?);
    if len > MAX_HEADER {
        return Err(damaged());
    }
    let mut block = fixed.to_vec();
    block.resize(12 + len as usize, 0);
    file.read_exact(&mut block[12..]).map_err(|_| damaged())?;
    #[derive(Deserialize)]
    struct Probe {
        format: u32,
    }
    let probe: Probe = serde_json::from_slice(&block[12..])?;
    if probe.format != 1 {
        return Err(Error::Corrupt("this package was made by a newer version of Simple Vault".into()));
    }
    let header: Header = serde_json::from_slice(&block[12..])?;
    if header.slots.len() > 8 {
        return Err(damaged());
    }
    Ok((header, block))
}

/// Parses a package's header without deriving any key.
#[cfg(test)]
pub(crate) fn probe_header(path: &Path) -> Result<()> {
    read_header(&mut Volumes::open(path)?).map(drop)
}

/// An opened package. Dropping it wipes its keys.
pub struct Package {
    path: PathBuf,
    file: Volumes,
    pub header: Header,
    master: Key,
    data_start: u64,
    entries: Vec<Entry>,
}

impl Package {
    pub fn open(path: &Path, password: &[u8], keyfile: Option<&Key>) -> Result<Package> {
        let mut file = Volumes::open(path)?;
        let (header, block) = read_header(&mut file)?;
        let factors = Factors::password(password).with_keyfile(keyfile);
        let slot = header.slots.iter().find(|s| s.kind == SlotKind::Password).ok_or_else(damaged)?;
        let master = slot.unwrap(&factors)?;

        let total = file.len;
        let data_start = block.len() as u64;
        if total < data_start + TRAILER {
            return Err(damaged());
        }
        let mut trailer = [0u8; TRAILER as usize];
        file.seek(SeekFrom::Start(total - TRAILER))?;
        file.read_exact(&mut trailer)?;
        if &trailer[16..] != END {
            return Err(damaged());
        }
        let number = |r: std::ops::Range<usize>| u64::from_be_bytes(trailer[r].try_into().expect("8 bytes"));
        let (index_at, index_len) = (number(0..8), number(8..16));
        if index_len > MAX_INDEX || index_at < data_start || index_at.checked_add(index_len) != Some(total - TRAILER) {
            return Err(damaged());
        }
        let mut sealed = vec![0u8; index_len as usize];
        file.seek(SeekFrom::Start(index_at))?;
        file.read_exact(&mut sealed)?;
        let plain = simple_vault_crypto::open(&master, &index_context(&block), &sealed)?;
        let index: Index = serde_json::from_slice(&plain)?;

        // The index is authentic, but whoever made the package chose its contents.
        if index.entries.len() > MAX_ENTRIES {
            return Err(damaged());
        }
        let data_len = index_at - data_start;
        let mut paths = HashSet::new();
        for e in &index.entries {
            safe::relative(&e.path)?;
            let in_range = e.offset.checked_add(e.length).is_some_and(|end| end <= data_len);
            if !paths.insert(e.path.to_lowercase()) || (!e.dir && (e.key.is_none() || !in_range)) {
                return Err(damaged());
            }
        }
        Ok(Package { path: path.to_path_buf(), file, header, master, data_start, entries: index.entries })
    }

    pub fn entries(&self) -> Vec<EntryInfo> {
        self.entries
            .iter()
            .enumerate()
            .map(|(index, e)| EntryInfo { index, path: e.path.clone(), dir: e.dir, size: e.size, mtime: e.mtime })
            .collect()
    }

    fn entry(&self, index: usize) -> Result<Entry> {
        self.entries.get(index).cloned().ok_or(Error::NotFound("the file in the package"))
    }

    /// Decrypts one file into `sink`, checking length and hash. Keep the output only on `Ok`.
    pub fn read(&mut self, index: usize, sink: &mut dyn Write, progress: Progress) -> Result<()> {
        let entry = self.entry(index)?;
        let key = entry.key.as_ref().ok_or_else(|| Error::invalid("that is a folder"))?;
        self.file.seek(SeekFrom::Start(self.data_start + entry.offset))?;
        let input = (&mut self.file).take(entry.length);
        let mut out = Checked { inner: sink, hash: Sha256::new(), count: 0, limit: entry.size, progress };
        let context = entry_context(&self.header.package_id);
        match self.header.compression {
            Compression::None => {
                decrypt(key, &context, input, &mut out).map_err(crypto_error)?;
            }
            Compression::Zstd => {
                let mut decoder = zstd::stream::write::Decoder::new(&mut out)?;
                // Bound the window so a hostile stream cannot demand huge buffers.
                decoder.window_log_max(27)?;
                decrypt(key, &context, input, &mut decoder).map_err(crypto_error)?;
                decoder.flush().map_err(explain)?;
            }
        }
        if out.count != entry.size || hex::encode(out.hash.finalize()) != entry.sha256 {
            return Err(Error::Corrupt("a file in the package does not match its record".into()));
        }
        Ok(())
    }

    /// A whole file in memory, for previews.
    pub fn read_into_memory(&mut self, index: usize, limit: u64) -> Result<Vec<u8>> {
        let size = self.entry(index)?.size;
        if size > limit {
            return Err(Error::invalid("the file is too large to preview"));
        }
        let mut out = Vec::with_capacity(size as usize);
        self.read(index, &mut out, &mut |_| true)?;
        Ok(out)
    }

    /// Random access to an uncompressed file.
    pub fn open_entry(&self, index: usize) -> Result<SealedReader<Volumes>> {
        let entry = self.entry(index)?;
        let key = entry.key.as_ref().ok_or_else(|| Error::invalid("that is a folder"))?;
        if self.header.compression != Compression::None {
            return Err(Error::invalid("compressed files cannot be read from the middle"));
        }
        Ok(SealedReader::new(
            Volumes::open(&self.path)?,
            self.data_start + entry.offset,
            entry.length,
            key,
            &entry_context(&self.header.package_id),
        )?)
    }

    /// Decrypts and checks everything without writing it anywhere.
    pub fn verify(&mut self, progress: Progress) -> Result<u64> {
        let mut files = 0;
        for i in 0..self.entries.len() {
            if !self.entries[i].dir {
                self.read(i, &mut io::sink(), progress)?;
                files += 1;
            }
        }
        Ok(files)
    }

    /// Total size of the chosen files once extracted (`None` = all).
    pub fn extracted_size(&self, indices: Option<&[usize]>) -> u64 {
        self.selection(indices).iter().map(|&i| self.entries[i].size).fold(0, u64::saturating_add)
    }

    /// The chosen entries plus everything inside chosen folders.
    fn selection(&self, indices: Option<&[usize]>) -> Vec<usize> {
        let Some(chosen) = indices else { return (0..self.entries.len()).collect() };
        let folders: Vec<String> =
            chosen.iter().filter_map(|&i| self.entries.get(i)).filter(|e| e.dir).map(|e| format!("{}/", e.path)).collect();
        (0..self.entries.len()).filter(|&i| chosen.contains(&i) || folders.iter().any(|f| self.entries[i].path.starts_with(f))).collect()
    }

    /// Extracts into `dest` without overwriting anything and without leaving `dest`, even if
    /// the destination contains symbolic links. Returns the number of files written.
    pub fn extract(&mut self, indices: Option<&[usize]>, dest: &Path, progress: Progress) -> Result<u64> {
        fs::create_dir_all(dest)?;
        let root = Dir::open_ambient_dir(dest, ambient_authority())?;
        let mut renamed: std::collections::HashMap<String, String> = Default::default();
        let mut count = 0;
        for i in self.selection(indices) {
            let entry = self.entry(i)?;
            let parts = safe::relative(&entry.path)?;
            // Walk down, creating folders; an existing item that is in the way gets a new name.
            let mut dir = root.try_clone()?;
            let mut prefix = String::new();
            for (depth, part) in parts.iter().enumerate() {
                let key = format!("{prefix}{part}");
                let is_leaf = depth + 1 == parts.len();
                let wants_dir = !is_leaf || entry.dir;
                let name = match renamed.get(&key) {
                    Some(n) => n.clone(),
                    None => {
                        let name = safe::free_name(&safe::platform_name(part), |n| match dir.symlink_metadata(n) {
                            Ok(m) => !(wants_dir && m.is_dir() && depth > 0),
                            Err(_) => false,
                        });
                        renamed.insert(key.clone(), name.clone());
                        name
                    }
                };
                prefix = format!("{key}/");
                if wants_dir {
                    match dir.create_dir(&name) {
                        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
                        _ => {}
                    }
                    dir = dir.open_dir(&name)?;
                    continue;
                }
                let temp = format!(".sv-partial-{}", hex::encode(random::<8>()));
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                let mut file = dir.open_with(&temp, &opts)?.into_std();
                let result = self.read(i, &mut file, progress).and_then(|()| {
                    apply_metadata(&file, &entry);
                    file.sync_all()?;
                    dir.rename(&temp, &dir, &name)?;
                    Ok(())
                });
                if let Err(e) = result {
                    let _ = dir.remove_file(&temp);
                    return Err(e);
                }
                count += 1;
            }
        }
        Ok(count)
    }

    /// Rewrites the package with `header`, copying the encrypted files as they are, then adding
    /// `add`. The old package stays until the new one has been written completely.
    fn rewrite(&mut self, header: Header, keep: &[usize], add: &[Source], progress: Progress) -> Result<()> {
        if !self.path.is_file() {
            return Err(Error::invalid("join the volumes into one file before changing a split package"));
        }
        let mut out = AtomicFile::new(&self.path)?;
        let mut writer = Writer::new(out.file(), header, self.master.clone())?;
        for &i in keep {
            let entry = self.entry(i)?;
            writer.copy_raw(&entry, &mut self.file, self.data_start)?;
        }
        for source in add {
            writer.add(source, progress)?;
        }
        writer.finish()?;
        out.commit()?;
        Ok(())
    }

    /// New password or keyfile. Old copies of the package still open with the old password.
    pub fn change_password(&mut self, password: &[u8], keyfile: Option<&Key>, kdf: Kdf) -> Result<()> {
        let options = Options {
            password,
            keyfile,
            cipher: self.header.cipher,
            kdf,
            compression: self.header.compression,
            kind: self.header.kind,
            volume_size: None,
        };
        let mut header = self.header.clone();
        header.slots = vec![password_slot(&options, &self.master)?];
        let keep: Vec<usize> = (0..self.entries.len()).collect();
        self.rewrite(header, &keep, &[], &mut |_| true)?;
        *self = Package::open(&self.path.clone(), password, keyfile)?;
        Ok(())
    }

    /// Adds files and removes entries (editable packages).
    pub fn edit(&mut self, remove: &[usize], add: &[Source], progress: Progress) -> Result<()> {
        if self.header.kind == Kind::File {
            return Err(Error::invalid("an encrypted single file cannot be edited; make a package instead"));
        }
        let removed = if remove.is_empty() { Vec::new() } else { self.selection(Some(remove)) };
        let keep: Vec<usize> = (0..self.entries.len()).filter(|i| !removed.contains(i)).collect();
        self.rewrite(self.header.clone(), &keep, add, progress)?;
        let file = Volumes::open(&self.path)?;
        let reread = read_index(file, &self.master)?;
        (self.file, self.data_start, self.entries) = reread;
        Ok(())
    }

    /// Re-encrypts into `output` with new keys and possibly another cipher or password.
    pub fn migrate(&mut self, output: &Path, options: &Options, progress: Progress) -> Result<()> {
        let staging = tempfile::Builder::new().prefix(".sv-migrate-").tempdir_in(output.parent().unwrap_or(Path::new(".")))?;
        // Stream each file straight from the old package into the new one, one at a time.
        let master = Key::random();
        let header = Header {
            format: 1,
            kind: self.header.kind,
            cipher: options.cipher,
            package_id: random(),
            slots: vec![password_slot(options, &master)?],
            compression: options.compression,
        };
        if output.exists() {
            return Err(Error::invalid("a file with that name already exists"));
        }
        let mut out = AtomicFile::new(output)?;
        let mut writer = Writer::new(out.file(), header, master)?;
        for i in 0..self.entries.len() {
            let entry = self.entry(i)?;
            if entry.dir {
                writer.add(&Source { path: entry.path, mtime: entry.mtime, mode: entry.mode, open: None }, progress)?;
                continue;
            }
            // Staged encrypted under a throw-away key: no plaintext touches the disk.
            let staged = staging.path().join("entry");
            let key = Key::random();
            {
                let mut file = File::create(&staged)?;
                let mut pipe = EncryptingSink::new(options.cipher, &key, &mut file);
                self.read(i, &mut pipe, &mut |_| true)?;
                pipe.finish()?;
            }
            let source = Source {
                path: entry.path,
                mtime: entry.mtime,
                mode: entry.mode,
                open: Some(Box::new(move || Ok(Box::new(DecryptingSource::open(&staged, &key)?) as Box<dyn Read>))),
            };
            writer.add(&source, progress)?;
        }
        writer.finish()?;
        out.commit()?;
        Ok(())
    }
}

fn read_index(mut file: Volumes, master: &Key) -> Result<(Volumes, u64, Vec<Entry>)> {
    let (_, block) = read_header(&mut file)?;
    let mut trailer = [0u8; TRAILER as usize];
    file.seek(SeekFrom::End(-(TRAILER as i64)))?;
    file.read_exact(&mut trailer)?;
    let at = u64::from_be_bytes(trailer[..8].try_into().map_err(|_| damaged())?);
    let len = u64::from_be_bytes(trailer[8..16].try_into().map_err(|_| damaged())?);
    if len > MAX_INDEX {
        return Err(damaged());
    }
    let mut sealed = vec![0u8; len as usize];
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(&mut sealed)?;
    let index: Index = serde_json::from_slice(&simple_vault_crypto::open(master, &index_context(&block), &sealed)?)?;
    Ok((file, block.len() as u64, index.entries))
}

/// Plaintext in, a series of independently sealed blocks out: lets migration stage a file on
/// disk without writing plaintext.
struct EncryptingSink<'a> {
    cipher: Cipher,
    key: &'a Key,
    out: &'a mut File,
    buf: Zeroizing<Vec<u8>>,
    block: u64,
}

const STAGE_BLOCK: usize = 1 << 20;

impl<'a> EncryptingSink<'a> {
    fn new(cipher: Cipher, key: &'a Key, out: &'a mut File) -> Self {
        EncryptingSink { cipher, key, out, buf: Zeroizing::new(Vec::with_capacity(STAGE_BLOCK)), block: 0 }
    }

    fn emit(&mut self) -> io::Result<()> {
        let sealed = seal(self.cipher, self.key, &self.block.to_be_bytes(), &self.buf).map_err(io::Error::other)?;
        self.out.write_all(&(sealed.len() as u32).to_be_bytes())?;
        self.out.write_all(&sealed)?;
        self.block += 1;
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            self.emit()?;
        }
        Ok(())
    }
}

impl Write for EncryptingSink<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(STAGE_BLOCK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == STAGE_BLOCK {
            self.emit()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct DecryptingSource {
    file: File,
    key: Key,
    buf: Zeroizing<Vec<u8>>,
    at: usize,
    block: u64,
}

impl DecryptingSource {
    fn open(path: &Path, key: &Key) -> Result<Self> {
        Ok(DecryptingSource { file: File::open(path)?, key: key.clone(), buf: Zeroizing::new(Vec::new()), at: 0, block: 0 })
    }
}

impl Read for DecryptingSource {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at == self.buf.len() {
            let mut len = [0u8; 4];
            match self.file.read_exact(&mut len) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
            let mut sealed = vec![0u8; u32::from_be_bytes(len) as usize];
            self.file.read_exact(&mut sealed)?;
            self.buf = simple_vault_crypto::open(&self.key, &self.block.to_be_bytes(), &sealed).map_err(io::Error::other)?;
            self.block += 1;
            self.at = 0;
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

fn apply_metadata(file: &File, entry: &Entry) {
    #[cfg(unix)]
    if entry.mode != 0 {
        // Never restore set-id or sticky bits from a package.
        let _ = file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode((entry.mode & 0o777) | 0o600));
    }
    if entry.mtime > 0 {
        let _ = file.set_modified(UNIX_EPOCH + Duration::from_millis(entry.mtime as u64));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::no_progress;
    use crate::vault::tests::KDF;

    fn options(password: &[u8], compression: Compression) -> Options<'_> {
        Options { password, keyfile: None, cipher: Cipher::Aes256Gcm, kdf: KDF, compression, kind: Kind::Pack, volume_size: None }
    }

    fn sample(root: &Path) -> PathBuf {
        let dir = root.join("Financial Documents");
        fs::create_dir_all(dir.join("taxes")).unwrap();
        fs::write(dir.join("taxes/return-2025.txt"), b"private figures").unwrap();
        fs::write(dir.join("statement.csv"), "1,2,3\n".repeat(100_000)).unwrap();
        fs::write(dir.join("noise.bin"), (0..3_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<_>>()).unwrap();
        dir
    }

    fn build(root: &Path, options: &Options) -> PathBuf {
        let (sources, skipped) = sources_from_disk(&[sample(root)]).unwrap();
        assert!(skipped.is_empty());
        let out = root.join("Financial Documents.svpack");
        create(&out, &sources, options, &mut no_progress()).unwrap();
        out
    }

    fn same_tree(a: &Path, b: &Path) {
        for e in fs::read_dir(a).unwrap().flatten() {
            let other = b.join(e.file_name());
            if e.path().is_dir() {
                same_tree(&e.path(), &other);
            } else {
                assert_eq!(fs::read(e.path()).unwrap(), fs::read(other).unwrap(), "{:?}", e.file_name());
            }
        }
    }

    #[test]
    fn transfer_open_and_extract_everything() {
        for compression in [Compression::None, Compression::Zstd] {
            let tmp = tempfile::tempdir().unwrap();
            let pack = build(tmp.path(), &options(b"package pw", compression));
            let raw = fs::read(&pack).unwrap();
            for secret in ["return-2025", "private figures", "Financial", "statement"] {
                assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()), "{secret} visible");
            }
            assert_eq!(Package::open(&pack, b"wrong", None).err().unwrap().code(), "auth");
            let mut p = Package::open(&pack, b"package pw", None).unwrap();
            assert_eq!(p.entries().len(), 5);
            assert_eq!(p.verify(&mut no_progress()).unwrap(), 3);
            let out = tmp.path().join("elsewhere");
            assert_eq!(p.extract(None, &out, &mut no_progress()).unwrap(), 3);
            same_tree(&tmp.path().join("Financial Documents"), &out.join("Financial Documents"));
            // Again: nothing is overwritten.
            p.extract(None, &out, &mut no_progress()).unwrap();
            assert!(out.join("Financial Documents (2)/statement.csv").exists());
            if compression == Compression::Zstd {
                assert!(raw.len() < 3_100_000, "compression had no effect: {}", raw.len());
            }
        }
    }

    #[test]
    fn extract_one_file_or_one_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let pack = build(tmp.path(), &options(b"pw", Compression::None));
        let mut p = Package::open(&pack, b"pw", None).unwrap();
        let folder = p.entries().iter().find(|e| e.path == "Financial Documents/taxes").unwrap().index;
        assert_eq!(p.extract(Some(&[folder]), &tmp.path().join("one"), &mut no_progress()).unwrap(), 1);
        assert!(tmp.path().join("one/Financial Documents/taxes/return-2025.txt").exists());
        let csv = p.entries().iter().find(|e| e.path.ends_with("statement.csv")).unwrap().index;
        let mut r = p.open_entry(csv).unwrap();
        r.seek(SeekFrom::Start(6)).unwrap();
        let mut six = [0u8; 6];
        r.read_exact(&mut six).unwrap();
        assert_eq!(&six, b"1,2,3\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_cannot_redirect_extraction() {
        let tmp = tempfile::tempdir().unwrap();
        let pack = build(tmp.path(), &options(b"pw", Compression::None));
        let dest = tmp.path().join("dest");
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::create_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink(&victim, dest.join("Financial Documents")).unwrap();
        Package::open(&pack, b"pw", None).unwrap().extract(None, &dest, &mut no_progress()).unwrap();
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
        assert!(dest.join("Financial Documents (2)/statement.csv").exists());
    }

    #[test]
    fn hostile_paths_are_refused_at_creation_and_opening() {
        let tmp = tempfile::tempdir().unwrap();
        for path in ["../evil", "/abs", "a/../../b"] {
            let source = Source { path: path.into(), mtime: 0, mode: 0, open: None };
            let out = tmp.path().join("bad.svpack");
            assert!(create(&out, &[source], &options(b"pw", Compression::None), &mut no_progress()).is_err(), "{path}");
            assert!(!out.exists());
        }
    }

    #[test]
    fn corruption_and_truncation_are_detected() {
        let tmp = tempfile::tempdir().unwrap();
        let pack = build(tmp.path(), &options(b"pw", Compression::None));
        let good = fs::read(&pack).unwrap();
        // Truncations anywhere lose the trailer or break the index.
        for keep in [0, 11, 200, good.len() / 2, good.len() - 1] {
            fs::write(&pack, &good[..keep]).unwrap();
            assert!(Package::open(&pack, b"pw", None).is_err(), "kept {keep}");
        }
        // A flipped bit in the data area is found by verification, and extraction writes no partial file.
        let mut bad = good.clone();
        bad[good.len() / 2] ^= 1;
        fs::write(&pack, bad).unwrap();
        let mut p = Package::open(&pack, b"pw", None).unwrap();
        assert!(p.verify(&mut no_progress()).is_err());
        let out = tmp.path().join("out");
        assert!(p.extract(None, &out, &mut no_progress()).is_err());
        for entry in walk(&out) {
            assert!(!entry.to_string_lossy().contains("partial"), "{entry:?}");
        }
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in fs::read_dir(dir).unwrap().flatten() {
            if e.path().is_dir() {
                out.extend(walk(&e.path()));
            }
            out.push(e.path());
        }
        out
    }

    #[test]
    fn password_change_edit_migrate_and_volumes() {
        let tmp = tempfile::tempdir().unwrap();
        let keyfile = simple_vault_crypto::read_keyfile(&b"some key bytes"[..]).unwrap();
        let pack = build(tmp.path(), &options(b"pw", Compression::Zstd));
        let mut p = Package::open(&pack, b"pw", None).unwrap();
        p.change_password(b"new", Some(&keyfile), KDF).unwrap();
        assert!(Package::open(&pack, b"pw", None).is_err());
        assert!(Package::open(&pack, b"new", None).is_err());
        let mut p = Package::open(&pack, b"new", Some(&keyfile)).unwrap();
        assert_eq!(p.verify(&mut no_progress()).unwrap(), 3);

        let extra = tmp.path().join("extra.txt");
        fs::write(&extra, b"added later").unwrap();
        let taxes = p.entries().iter().find(|e| e.path.ends_with("/taxes")).unwrap().index;
        p.edit(&[taxes], &sources_from_disk(&[extra]).unwrap().0, &mut no_progress()).unwrap();
        let paths: Vec<String> = p.entries().into_iter().map(|e| e.path).collect();
        assert!(paths.contains(&"extra.txt".to_string()) && !paths.iter().any(|p| p.contains("taxes")));
        assert_eq!(p.verify(&mut no_progress()).unwrap(), 3);

        let moved = tmp.path().join("moved.svpack");
        let mut o = options(b"third", Compression::None);
        o.cipher = Cipher::XChaCha20Poly1305;
        p.migrate(&moved, &o, &mut no_progress()).unwrap();
        let mut m = Package::open(&moved, b"third", None).unwrap();
        assert_eq!(m.header.cipher, Cipher::XChaCha20Poly1305);
        assert_eq!(m.verify(&mut no_progress()).unwrap(), 3);

        let (sources, _) = sources_from_disk(&[tmp.path().join("Financial Documents")]).unwrap();
        let split_at = tmp.path().join("split.svpack");
        let mut o = options(b"pw", Compression::None);
        o.volume_size = Some(1 << 20);
        create(&split_at, &sources, &o, &mut no_progress()).unwrap();
        assert!(!split_at.exists() && volume(&split_at, 3).exists());
        for opened in [split_at.clone(), volume(&split_at, 1)] {
            assert_eq!(Package::open(&opened, b"pw", None).unwrap().verify(&mut no_progress()).unwrap(), 3);
        }
        fs::remove_file(volume(&split_at, 2)).unwrap();
        assert!(Package::open(&split_at, b"pw", None).is_err());
    }

    #[test]
    fn a_lying_size_stops_decompression() {
        // The index is written by whoever made the package, so sizes are only claims.
        let tmp = tempfile::tempdir().unwrap();
        let pack = build(tmp.path(), &options(b"pw", Compression::Zstd));
        let mut p = Package::open(&pack, b"pw", None).unwrap();
        let csv = p.entries().iter().find(|e| e.path.ends_with("statement.csv")).unwrap().index;
        p.entries[csv].size = 1000;
        let mut out = Vec::new();
        assert_eq!(p.read(csv, &mut out, &mut no_progress()).err().unwrap().code(), "corrupt");
        assert!(out.len() <= 1000);
    }

    #[test]
    fn cancel_leaves_no_package() {
        let tmp = tempfile::tempdir().unwrap();
        let (sources, _) = sources_from_disk(&[sample(tmp.path())]).unwrap();
        let out = tmp.path().join("x.svpack");
        let mut stop = |_: u64| false;
        assert!(matches!(create(&out, &sources, &options(b"pw", Compression::None), &mut stop), Err(Error::Cancelled)));
        assert!(!out.exists());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }
}
