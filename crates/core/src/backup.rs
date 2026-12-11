//! Encrypted backups. A vault's files are already encrypted, so a backup is an authenticated
//! copy of them: either one `.svbackup` file, or an incremental folder that stores each object
//! once. Format in FILE_FORMAT.md. Restoring always creates a new vault folder.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use simple_vault_crypto::{Factors, Key, Mac, SlotKind, decrypt, open, seal};

use crate::model::Catalog;
use crate::paths::{AtomicFile, write_private};
use crate::vault::{HEADER_FILE, Header, Progress, Vault, decode_snapshot, object_path, unlock_header};
use crate::{Error, Result, now};

const FULL: &[u8; 8] = b"SVBACK1\n";
const INCREMENTAL: &[u8; 8] = b"SVBMAN1\n";
const MAX_META: u64 = 512 << 20;
pub const FOLDER_SUFFIX: &str = ".svbackups";

fn mac_key(master: &Key, vault_id: &[u8; 16]) -> Key {
    master.subkey(vault_id, b"simple-vault/backup-mac/v1")
}

fn damaged() -> Error {
    Error::Corrupt("this backup is incomplete or has been altered".into())
}

/// The vault's own files that make up its current state.
struct State {
    header: Vec<u8>,
    catalog_name: String,
    catalog: Vec<u8>,
    objects: Vec<[u8; 16]>,
}

fn current_state(vault: &mut Vault) -> Result<State> {
    vault.save()?;
    let catalog_name = vault.latest_snapshot()?;
    let mut objects: Vec<[u8; 16]> = vault.catalog.versions().map(|v| v.object).collect();
    objects.sort_unstable();
    objects.dedup();
    Ok(State {
        header: fs::read(vault.dir().join(HEADER_FILE))?,
        catalog: fs::read(vault.dir().join("catalog").join(&catalog_name))?,
        catalog_name,
        objects,
    })
}

fn object_name(id: &[u8; 16]) -> String {
    let hexed = hex::encode(id);
    format!("objects/{}/{hexed}", &hexed[..2])
}

struct MacWriter<'a> {
    out: &'a mut File,
    mac: Mac,
}

impl Write for MacWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.mac.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Copies `reader` to `sink` in pieces, reporting progress.
fn pump(mut reader: impl Read, sink: &mut dyn Write, progress: Progress) -> Result<u64> {
    let mut buf = vec![0u8; 128 * 1024];
    let mut total = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(total);
        }
        sink.write_all(&buf[..n])?;
        total += n as u64;
        if !progress(n as u64) {
            return Err(Error::Cancelled);
        }
    }
}

/// Writes a single-file backup. `output` must not exist.
pub fn full(vault: &mut Vault, output: &Path, progress: Progress) -> Result<()> {
    if output.exists() {
        return Err(Error::invalid("a file with that name already exists"));
    }
    if output.starts_with(vault.dir()) {
        return Err(Error::invalid("keep backups outside the vault folder"));
    }
    let state = current_state(vault)?;
    let id = vault.header().vault_id;
    let mut file = AtomicFile::new(output)?;
    let mut out = MacWriter { out: file.file(), mac: mac_key(vault.master(), &id).mac() };
    out.write_all(FULL)?;
    out.write_all(&id)?;
    let mut record = |out: &mut MacWriter, name: &str, len: u64, data: &mut dyn Read| -> Result<()> {
        out.write_all(&(name.len() as u16).to_be_bytes())?;
        out.write_all(name.as_bytes())?;
        out.write_all(&len.to_be_bytes())?;
        if pump(data.take(len), out, progress)? != len {
            return Err(Error::Corrupt("a file changed while it was being backed up".into()));
        }
        Ok(())
    };
    record(&mut out, HEADER_FILE, state.header.len() as u64, &mut state.header.as_slice())?;
    let catalog_name = format!("catalog/{}", state.catalog_name);
    record(&mut out, &catalog_name, state.catalog.len() as u64, &mut state.catalog.as_slice())?;
    for object in &state.objects {
        let mut f = File::open(vault.object_path(object))?;
        let len = f.metadata()?.len();
        record(&mut out, &object_name(object), len, &mut f)?;
    }
    out.write_all(&0u16.to_be_bytes())?;
    let MacWriter { out: raw, mac } = out;
    raw.write_all(&mac.finish())?;
    file.commit()?;
    vault.log("backup-created", "single file");
    vault.save()
}

#[derive(Serialize, Deserialize)]
struct PublicList {
    objects: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    created: i64,
    catalog: String,
    #[serde(with = "hex::serde")]
    catalog_data: Vec<u8>,
}

fn manifest_context(vault_id: &[u8; 16], public: &[u8]) -> Vec<u8> {
    [b"backup".as_slice(), vault_id, &Sha256::digest(public)].concat()
}

/// Adds a backup to the incremental folder `<dest>/<vault name>.svbackups`, copying only the
/// objects it does not have yet. Then keeps the newest `keep` backups (0 = all).
pub fn incremental(vault: &mut Vault, dest: &Path, keep: usize, progress: Progress) -> Result<PathBuf> {
    if dest.starts_with(vault.dir()) {
        return Err(Error::invalid("keep backups outside the vault folder"));
    }
    let state = current_state(vault)?;
    let root = dest.join(format!("{}{FOLDER_SUFFIX}", vault.name()));
    fs::create_dir_all(root.join("snapshots"))?;
    for object in &state.objects {
        let target = object_path(&root, object);
        let source = vault.object_path(object);
        let len = fs::metadata(&source)?.len();
        // Objects never change, so one of the right size is already complete.
        if fs::metadata(&target).is_ok_and(|m| m.len() == len) {
            continue;
        }
        fs::create_dir_all(target.parent().ok_or_else(damaged)?)?;
        let mut out = AtomicFile::new(&target)?;
        pump(File::open(source)?, out.file(), progress)?;
        out.commit()?;
    }
    let id = vault.header().vault_id;
    let public = serde_json::to_vec(&PublicList { objects: state.objects.iter().map(hex::encode).collect() })?;
    let created = now();
    let private = serde_json::to_vec(&Sealed { created, catalog: state.catalog_name, catalog_data: state.catalog })?;
    let sealed = seal(vault.header().cipher, vault.master(), &manifest_context(&id, &public), &private)?;
    let mut bytes = INCREMENTAL.to_vec();
    bytes.extend((state.header.len() as u32).to_be_bytes());
    bytes.extend(&state.header);
    bytes.extend((public.len() as u32).to_be_bytes());
    bytes.extend(&public);
    bytes.extend(sealed);
    let path =
        (0..).map(|n| root.join("snapshots").join(format!("{}.svbm", created + n))).find(|p| !p.exists()).expect("an unused name exists");
    write_private(&path, &bytes)?;
    if keep > 0 {
        prune(&root, keep)?;
    }
    vault.log("backup-created", "incremental");
    vault.save()?;
    Ok(path)
}

struct Manifest {
    header: Vec<u8>,
    public: Vec<u8>,
    objects: Vec<[u8; 16]>,
    sealed: Vec<u8>,
}

fn read_manifest(path: &Path) -> Result<Manifest> {
    let mut f = File::open(path)?;
    if f.metadata()?.len() > MAX_META {
        return Err(damaged());
    }
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    let mut rest = bytes.strip_prefix(INCREMENTAL.as_slice()).ok_or_else(damaged)?;
    let mut block = || -> Result<Vec<u8>> {
        let (len, tail) = rest.split_at_checked(4).ok_or_else(damaged)?;
        let len = u32::from_be_bytes(len.try_into().map_err(|_| damaged())?) as usize;
        let (data, tail) = tail.split_at_checked(len).ok_or_else(damaged)?;
        rest = tail;
        Ok(data.to_vec())
    };
    let header = block()?;
    let public = block()?;
    let list: PublicList = serde_json::from_slice(&public)?;
    let objects = list.objects.iter().map(|s| <[u8; 16] as hex::FromHex>::from_hex(s).map_err(|_| damaged())).collect::<Result<_>>()?;
    Ok(Manifest { header, public, objects, sealed: rest.to_vec() })
}

#[derive(Debug, Serialize)]
pub struct BackupEntry {
    pub path: PathBuf,
    pub created: i64,
}

/// The backups in an incremental folder, newest first.
pub fn list(root: &Path) -> Result<Vec<BackupEntry>> {
    let mut out: Vec<BackupEntry> = fs::read_dir(root.join("snapshots"))?
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            let created = path.file_name()?.to_str()?.strip_suffix(".svbm")?.parse().ok()?;
            Some(BackupEntry { path, created })
        })
        .collect();
    out.sort_by_key(|b| -b.created);
    Ok(out)
}

fn prune(root: &Path, keep: usize) -> Result<()> {
    let backups = list(root)?;
    if backups.len() <= keep {
        return Ok(());
    }
    // Objects are only removed if every kept manifest could be read.
    let mut needed = HashSet::new();
    for b in &backups[..keep] {
        needed.extend(read_manifest(&b.path)?.objects);
    }
    for old in &backups[keep..] {
        let objects = read_manifest(&old.path).map(|m| m.objects).unwrap_or_default();
        fs::remove_file(&old.path)?;
        for id in objects.iter().filter(|id| !needed.contains(*id)) {
            let _ = fs::remove_file(object_path(root, id));
        }
    }
    Ok(())
}

/// What a backup holds, shown before restoring it.
#[derive(Debug, Serialize)]
pub struct Preview {
    pub created: i64,
    pub records: usize,
    pub files: usize,
    pub bytes: u64,
    /// Up to 50 record names, newest first.
    pub recent: Vec<String>,
}

fn preview_of(catalog: &Catalog, created: i64) -> Preview {
    let mut items: Vec<_> = catalog.items.values().filter(|i| i.meta.trashed.is_none()).collect();
    items.sort_by_key(|i| -i.meta.modified);
    Preview {
        created,
        records: items.len(),
        files: catalog.nodes.values().filter(|n| !n.is_dir() && n.meta.trashed.is_none()).count(),
        bytes: catalog.versions().map(|v| v.size).sum(),
        recent: items.iter().take(50).map(|i| i.title.clone()).collect(),
    }
}

/// One file inside a backup.
struct Record {
    name: String,
    at: u64,
    len: u64,
}

struct Opened {
    header: Vec<u8>,
    catalog_name: String,
    catalog_data: Vec<u8>,
    catalog: Catalog,
    created: i64,
    /// Where each object's ciphertext is: (file, offset, length).
    objects: Vec<([u8; 16], PathBuf, u64, u64)>,
}

fn parse_object_name(name: &str) -> Option<[u8; 16]> {
    let id = <[u8; 16] as hex::FromHex>::from_hex(name.rsplit('/').next()?).ok()?;
    (object_name(&id) == name).then_some(id)
}

/// Authenticates a whole single-file backup and indexes it.
fn open_full(path: &Path, kind: SlotKind, factors: &Factors, progress: Progress) -> Result<Opened> {
    let mut f = File::open(path)?;
    let total = f.metadata()?.len();
    let mut fixed = [0u8; 24];
    f.read_exact(&mut fixed).map_err(|_| damaged())?;
    let vault_id: [u8; 16] = fixed[8..].try_into().map_err(|_| damaged())?;
    let mut records = Vec::new();
    let mut at = 24u64;
    loop {
        let mut len = [0u8; 2];
        f.seek(SeekFrom::Start(at))?;
        f.read_exact(&mut len).map_err(|_| damaged())?;
        at += 2;
        let n = usize::from(u16::from_be_bytes(len));
        if n == 0 {
            break;
        }
        if n > 256 || records.len() > 2_000_000 {
            return Err(damaged());
        }
        let mut name = vec![0u8; n];
        f.read_exact(&mut name).map_err(|_| damaged())?;
        let mut size = [0u8; 8];
        f.read_exact(&mut size).map_err(|_| damaged())?;
        let size = u64::from_be_bytes(size);
        at += n as u64 + 8;
        if size > total.saturating_sub(at) {
            return Err(damaged());
        }
        records.push(Record { name: String::from_utf8(name).map_err(|_| damaged())?, at, len: size });
        at += size;
    }
    if at + 32 != total || records.len() < 2 || records[0].name != HEADER_FILE || records[1].len > MAX_META || records[0].len > 1 << 21 {
        return Err(damaged());
    }
    let read = |f: &mut File, r: &Record| -> Result<Vec<u8>> {
        let mut data = vec![0u8; r.len as usize];
        f.seek(SeekFrom::Start(r.at))?;
        f.read_exact(&mut data)?;
        Ok(data)
    };
    let header = read(&mut f, &records[0])?;
    let (parsed, master) = unlock_header(&header, kind, factors)?;
    if parsed.vault_id != vault_id {
        return Err(damaged());
    }

    f.seek(SeekFrom::Start(0))?;
    let mut mac = mac_key(&master, &vault_id).mac();
    let mut remaining = total - 32;
    let mut buf = vec![0u8; 128 * 1024];
    while remaining > 0 {
        let n = (buf.len() as u64).min(remaining) as usize;
        f.read_exact(&mut buf[..n])?;
        mac.update(&buf[..n]);
        remaining -= n as u64;
        if !progress(n as u64) {
            return Err(Error::Cancelled);
        }
    }
    let mut tag = [0u8; 32];
    f.read_exact(&mut tag)?;
    mac.verify(&tag).map_err(|_| damaged())?;

    let catalog_data = read(&mut f, &records[1])?;
    let catalog_name = records[1].name.strip_prefix("catalog/").filter(|n| crate::safe::name(n).is_ok()).ok_or_else(damaged)?.to_string();
    let catalog = decode_snapshot(&master, &vault_id, &catalog_data)?;
    let objects = records[2..]
        .iter()
        .map(|r| parse_object_name(&r.name).map(|id| (id, path.to_path_buf(), r.at, r.len)).ok_or_else(damaged))
        .collect::<Result<_>>()?;
    let created =
        f.metadata()?.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64);
    Ok(Opened { header, catalog_name, catalog_data, catalog, created, objects })
}

fn open_incremental(path: &Path, kind: SlotKind, factors: &Factors) -> Result<Opened> {
    let m = read_manifest(path)?;
    let (header, master) = unlock_header(&m.header, kind, factors)?;
    let private = open(&master, &manifest_context(&header.vault_id, &m.public), &m.sealed)?;
    let sealed: Sealed = serde_json::from_slice(&private)?;
    crate::safe::name(&sealed.catalog)?;
    let catalog = decode_snapshot(&master, &header.vault_id, &sealed.catalog_data)?;
    let root = path.parent().and_then(Path::parent).ok_or_else(damaged)?;
    let objects = m
        .objects
        .iter()
        .map(|id| {
            let file = object_path(root, id);
            let len = fs::metadata(&file).map_err(|_| Error::Corrupt("the backup folder is missing a stored file".into()))?.len();
            Ok((*id, file, 0, len))
        })
        .collect::<Result<_>>()?;
    Ok(Opened {
        header: m.header,
        catalog_name: sealed.catalog,
        catalog_data: sealed.catalog_data,
        catalog,
        created: sealed.created,
        objects,
    })
}

fn open_any(source: &Path, kind: SlotKind, factors: &Factors, progress: Progress) -> Result<Opened> {
    let mut magic = [0u8; 8];
    File::open(source)?.read_exact(&mut magic).map_err(|_| damaged())?;
    match &magic {
        FULL => open_full(source, kind, factors, progress),
        INCREMENTAL => open_incremental(source, kind, factors),
        _ => Err(Error::invalid("this is not a Simple Vault backup")),
    }
}

/// The public header inside a backup, to learn what unlocking it needs.
pub fn peek(source: &Path) -> Result<Header> {
    let mut f = File::open(source)?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).map_err(|_| damaged())?;
    match &magic {
        FULL => {
            let mut rest = [0u8; 16 + 2];
            f.read_exact(&mut rest).map_err(|_| damaged())?;
            let n = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
            f.seek(SeekFrom::Current(n as i64))?;
            let mut len = [0u8; 8];
            f.read_exact(&mut len).map_err(|_| damaged())?;
            let len = u64::from_be_bytes(len);
            if len > 1 << 21 {
                return Err(damaged());
            }
            let mut header = vec![0u8; len as usize];
            f.read_exact(&mut header).map_err(|_| damaged())?;
            Header::parse(&header)
        }
        INCREMENTAL => Header::parse(&read_manifest(source)?.header),
        _ => Err(Error::invalid("this is not a Simple Vault backup")),
    }
}

/// Opens a backup without writing anything. With `deep`, also decrypts and checks every file.
pub fn inspect(source: &Path, kind: SlotKind, factors: &Factors, deep: bool, progress: Progress) -> Result<Preview> {
    let opened = open_any(source, kind, factors, progress)?;
    if deep {
        for version in opened.catalog.versions() {
            let (_, file, at, len) = opened.objects.iter().find(|o| o.0 == version.object).ok_or_else(damaged)?;
            let mut f = File::open(file)?;
            f.seek(SeekFrom::Start(*at))?;
            let mut hasher = HashSink(Sha256::new());
            decrypt(&version.key, &[b"object".as_slice(), &version.object].concat(), f.take(*len), &mut hasher)?;
            if <[u8; 32]>::from(hasher.0.finalize()) != version.sha256 {
                return Err(damaged());
            }
            if !progress(version.size) {
                return Err(Error::Cancelled);
            }
        }
    }
    Ok(preview_of(&opened.catalog, opened.created))
}

struct HashSink(Sha256);

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Restores into `target`, which must not exist or be empty. Existing vaults are never touched.
pub fn restore(source: &Path, kind: SlotKind, factors: &Factors, target: &Path, progress: Progress) -> Result<()> {
    if target.exists() && fs::read_dir(target)?.next().is_some() {
        return Err(Error::invalid("restore into a new or empty folder"));
    }
    let opened = open_any(source, kind, factors, progress)?;
    let parent = target.parent().ok_or_else(|| Error::invalid("choose a folder to restore into"))?;
    fs::create_dir_all(parent)?;
    // Build beside the target and rename, so a failure leaves nothing half-restored.
    let staging = tempfile::Builder::new().prefix(".sv-restore-").tempdir_in(parent)?;
    fs::create_dir_all(staging.path().join("catalog"))?;
    fs::create_dir_all(staging.path().join("objects"))?;
    write_private(&staging.path().join(HEADER_FILE), &opened.header)?;
    write_private(&staging.path().join("catalog").join(&opened.catalog_name), &opened.catalog_data)?;
    for (id, file, at, len) in &opened.objects {
        let out_path = object_path(staging.path(), id);
        fs::create_dir_all(out_path.parent().ok_or_else(damaged)?)?;
        let mut f = File::open(file)?;
        f.seek(SeekFrom::Start(*at))?;
        let mut out = AtomicFile::new(&out_path)?;
        if pump(f.take(*len), out.file(), progress)? != *len {
            return Err(damaged());
        }
        out.commit()?;
    }
    if target.exists() {
        fs::remove_dir(target)?;
    }
    fs::rename(staging.keep(), target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::items::{ItemInput, save};
    use crate::vault::no_progress;
    use crate::vault::tests::{open_pw, options};
    use crate::{files, model};

    fn setup(root: &Path) -> Vault {
        let (mut v, _) = Vault::create(&root.join("Personal"), b"pw", &options(), "aaaaaaaa").unwrap();
        save(&mut v, ItemInput { title: "bank".into(), ..Default::default() }).unwrap();
        let f = root.join("doc.txt");
        fs::write(&f, b"document body").unwrap();
        files::import(&mut v, &[f], None, files::OnConflict::KeepBoth, &mut no_progress()).unwrap();
        v
    }

    fn pw() -> Factors<'static> {
        Factors::password(b"pw")
    }

    fn check_restored(source: &Path, target: &Path) {
        restore(source, SlotKind::Password, &pw(), target, &mut no_progress()).unwrap();
        let v = open_pw(target, "pw").unwrap();
        assert_eq!(v.catalog.items.values().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["bank"]);
        let id = v.catalog.nodes.values().find(|n| matches!(n.data, model::NodeData::File { .. })).unwrap().meta.id;
        assert_eq!(files::read_into_memory(&v, &id, 100).unwrap(), b"document body");
        assert!(v.check(&mut no_progress()).unwrap().is_healthy());
    }

    #[test]
    fn full_backup_restores_and_rejects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let mut v = setup(tmp.path());
        let backup = tmp.path().join("Personal.svbackup");
        full(&mut v, &backup, &mut no_progress()).unwrap();
        assert!(full(&mut v, &backup, &mut no_progress()).is_err());
        assert_eq!(peek(&backup).unwrap().vault_id, v.header().vault_id);
        let preview = inspect(&backup, SlotKind::Password, &pw(), true, &mut no_progress()).unwrap();
        assert_eq!((preview.records, preview.files), (1, 1));
        assert!(inspect(&backup, SlotKind::Password, &Factors::password(b"no"), false, &mut no_progress()).is_err());
        check_restored(&backup, &tmp.path().join("restored"));
        // Existing data is never overwritten.
        assert!(restore(&backup, SlotKind::Password, &pw(), v.dir(), &mut no_progress()).is_err());

        let good = fs::read(&backup).unwrap();
        for at in [30, good.len() / 2, good.len() - 40, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            fs::write(&backup, bad).unwrap();
            let target = tmp.path().join("never");
            assert!(restore(&backup, SlotKind::Password, &pw(), &target, &mut no_progress()).is_err(), "byte {at}");
            assert!(!target.exists());
        }
        fs::write(&backup, &good[..good.len() - 100]).unwrap();
        assert!(inspect(&backup, SlotKind::Password, &pw(), false, &mut no_progress()).is_err());
    }

    #[test]
    fn incremental_backups_share_objects_and_honour_retention() {
        let tmp = tempfile::tempdir().unwrap();
        let mut v = setup(tmp.path());
        let dest = tmp.path().join("backups");
        let first = incremental(&mut v, &dest, 0, &mut no_progress()).unwrap();
        let second = incremental(&mut v, &dest, 0, &mut no_progress()).unwrap();
        let root = dest.join("Personal.svbackups");
        assert_eq!(list(&root).unwrap().len(), 2);
        check_restored(&first, &tmp.path().join("r1"));
        check_restored(&second, &tmp.path().join("r2"));
        // Delete the file, then keep only the newest backup: its object goes too.
        let node = *v.catalog.nodes.keys().next().unwrap();
        let object = v.catalog.versions().next().unwrap().object;
        files::purge(&mut v, &[node]).unwrap();
        assert!(object_path(&root, &object).exists());
        incremental(&mut v, &dest, 1, &mut no_progress()).unwrap();
        assert_eq!(list(&root).unwrap().len(), 1);
        assert!(!object_path(&root, &object).exists());
    }
}
