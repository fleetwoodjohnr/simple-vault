//! Files and folders stored inside a vault: import, export, organise, versions.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::items::{Query, clean_tags};
use crate::model::{Meta, Node, NodeData, Version};
use crate::paths::AtomicFile;
use crate::vault::{Progress, Vault};
use crate::{Error, Result, now, safe};

const DAY_MS: i64 = 86_400_000;
const MAX_DEPTH: usize = 128;
const MAX_INDEXED: u64 = 1 << 20;

#[derive(Debug, Serialize)]
pub struct NodeInfo {
    pub id: Uuid,
    pub parent: Option<Uuid>,
    pub name: String,
    pub dir: bool,
    pub size: u64,
    pub created: i64,
    pub modified: i64,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub description: String,
    pub trashed: Option<i64>,
    pub versions: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub files: u64,
    pub folders: u64,
    pub bytes: u64,
    /// Path and reason.
    pub skipped: Vec<(String, String)>,
}

/// What to do when an imported name already exists in the destination.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnConflict {
    #[default]
    KeepBoth,
    /// The existing file gets a new version; its old contents stay in history.
    NewVersion,
    Skip,
}

#[derive(Debug, Serialize)]
pub struct VersionInfo {
    pub index: usize,
    pub size: u64,
    pub added: i64,
    pub mtime: i64,
    pub current: bool,
}

pub fn info(node: &Node) -> NodeInfo {
    NodeInfo {
        id: node.meta.id,
        parent: node.parent,
        name: node.name.clone(),
        dir: node.is_dir(),
        size: node.current().map_or(0, |v| v.size),
        created: node.meta.created,
        modified: node.meta.modified,
        favorite: node.meta.favorite,
        tags: node.meta.tags.clone(),
        description: node.description.clone(),
        trashed: node.meta.trashed,
        versions: node.versions().len(),
    }
}

pub fn list(vault: &Vault) -> Vec<NodeInfo> {
    vault.catalog.nodes.values().map(info).collect()
}

pub fn get<'a>(vault: &'a Vault, id: &Uuid) -> Result<&'a Node> {
    vault.catalog.nodes.get(id).ok_or(Error::NotFound("the file"))
}

fn get_mut<'a>(vault: &'a mut Vault, id: &Uuid) -> Result<&'a mut Node> {
    vault.catalog.nodes.get_mut(id).ok_or(Error::NotFound("the file"))
}

fn check_parent(vault: &Vault, parent: Option<Uuid>) -> Result<()> {
    match parent {
        Some(p) if !get(vault, &p)?.is_dir() => Err(Error::invalid("the destination is not a folder")),
        _ => Ok(()),
    }
}

/// Names (lower-cased) already used in a folder.
fn siblings(vault: &Vault, parent: Option<Uuid>) -> HashMap<String, Uuid> {
    vault
        .catalog
        .nodes
        .values()
        .filter(|n| n.parent == parent && n.meta.trashed.is_none())
        .map(|n| (n.name.to_lowercase(), n.meta.id))
        .collect()
}

fn new_node(parent: Option<Uuid>, name: String, data: NodeData) -> Node {
    Node { meta: Meta::new(), parent, name, description: String::new(), data }
}

pub fn make_folder(vault: &mut Vault, parent: Option<Uuid>, name: &str) -> Result<Uuid> {
    check_parent(vault, parent)?;
    let name = safe::name(name.trim())?;
    if siblings(vault, parent).contains_key(&name.to_lowercase()) {
        return Err(Error::invalid("something with that name already exists here"));
    }
    let node = new_node(parent, name.to_string(), NodeData::Dir);
    let id = node.meta.id;
    vault.catalog.nodes.insert(id, node);
    vault.save()?;
    Ok(id)
}

pub fn rename(vault: &mut Vault, id: &Uuid, name: &str) -> Result<()> {
    let name = safe::name(name.trim())?.to_string();
    let parent = get(vault, id)?.parent;
    if siblings(vault, parent).get(&name.to_lowercase()).is_some_and(|other| other != id) {
        return Err(Error::invalid("something with that name already exists here"));
    }
    let node = get_mut(vault, id)?;
    node.name = name;
    node.meta.touch();
    vault.save()
}

pub fn set_details(vault: &mut Vault, id: &Uuid, description: &str, tags: &[String], favorite: bool) -> Result<()> {
    let node = get_mut(vault, id)?;
    node.description = description.to_string();
    node.meta.tags = clean_tags(tags);
    node.meta.favorite = favorite;
    node.meta.touch();
    vault.save()
}

/// `id` and every folder above it.
fn ancestry(vault: &Vault, id: Uuid) -> Vec<Uuid> {
    let mut chain = vec![id];
    let mut at = id;
    while let Some(parent) = vault.catalog.nodes.get(&at).and_then(|n| n.parent) {
        if chain.contains(&parent) {
            break;
        }
        chain.push(parent);
        at = parent;
    }
    chain
}

pub fn move_to(vault: &mut Vault, ids: &[Uuid], parent: Option<Uuid>) -> Result<()> {
    check_parent(vault, parent)?;
    if let Some(p) = parent
        && ancestry(vault, p).iter().any(|a| ids.contains(a))
    {
        return Err(Error::invalid("a folder cannot be moved into itself"));
    }
    let mut used = siblings(vault, parent);
    for id in ids {
        let node = get(vault, id)?;
        if node.parent == parent {
            continue;
        }
        let name = safe::free_name(&node.name, |n| used.contains_key(&n.to_lowercase()));
        used.insert(name.to_lowercase(), *id);
        let node = get_mut(vault, id)?;
        node.parent = parent;
        node.name = name;
        node.meta.touch();
    }
    vault.save()
}

/// Every node under `roots`, parents before children, including the roots.
pub fn subtree(vault: &Vault, roots: &[Uuid]) -> Vec<Uuid> {
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for n in vault.catalog.nodes.values() {
        if let Some(p) = n.parent {
            children.entry(p).or_default().push(n.meta.id);
        }
    }
    let mut seen = HashSet::new();
    let mut queue: Vec<Uuid> = roots.iter().rev().copied().collect();
    let mut out = Vec::new();
    while let Some(id) = queue.pop() {
        if vault.catalog.nodes.contains_key(&id) && seen.insert(id) {
            out.push(id);
            queue.extend(children.get(&id).into_iter().flatten().copied());
        }
    }
    out
}

/// Copies files and folders (with fresh encryption) next to the originals or into `parent`.
pub fn duplicate(vault: &mut Vault, ids: &[Uuid], parent: Option<Uuid>, progress: Progress) -> Result<()> {
    check_parent(vault, parent)?;
    let mut new_ids: HashMap<Uuid, Uuid> = HashMap::new();
    let mut used = siblings(vault, parent);
    for id in subtree(vault, ids) {
        let mut node = get(vault, &id)?.clone();
        if node.meta.trashed.is_some() {
            continue;
        }
        node.meta = Meta { tags: node.meta.tags.clone(), ..Meta::new() };
        match node.parent.and_then(|p| new_ids.get(&p)) {
            Some(&p) if !ids.contains(&id) => node.parent = Some(p),
            _ => {
                node.parent = parent;
                node.name = safe::free_name(&node.name, |n| used.contains_key(&n.to_lowercase()));
                used.insert(node.name.to_lowercase(), node.meta.id);
            }
        }
        if let Some(current) = node.current().cloned() {
            let source = vault.open_object(&current)?;
            let mut copy = vault.write_object(source, progress)?;
            (copy.mtime, copy.mode, copy.text) = (current.mtime, current.mode, current.text);
            node.data = NodeData::File { versions: vec![copy] };
        }
        new_ids.insert(id, node.meta.id);
        vault.catalog.nodes.insert(node.meta.id, node);
    }
    vault.save()
}

/// Copies files and folders into another unlocked vault.
pub fn copy_to(from: &Vault, ids: &[Uuid], to: &mut Vault, parent: Option<Uuid>, progress: Progress) -> Result<()> {
    check_parent(to, parent)?;
    let mut new_ids: HashMap<Uuid, Uuid> = HashMap::new();
    let mut used = siblings(to, parent);
    for id in subtree(from, ids) {
        let mut node = get(from, &id)?.clone();
        if node.meta.trashed.is_some() {
            continue;
        }
        node.meta = Meta { tags: node.meta.tags.clone(), ..Meta::new() };
        match node.parent.and_then(|p| new_ids.get(&p)) {
            Some(&p) if !ids.contains(&id) => node.parent = Some(p),
            _ => {
                node.parent = parent;
                node.name = safe::free_name(&node.name, |n| used.contains_key(&n.to_lowercase()));
                used.insert(node.name.to_lowercase(), node.meta.id);
            }
        }
        if let Some(current) = node.current().cloned() {
            let mut copy = to.write_object(from.open_object(&current)?, progress)?;
            (copy.mtime, copy.mode, copy.text) = (current.mtime, current.mode, current.text);
            node.data = NodeData::File { versions: vec![copy] };
        }
        new_ids.insert(id, node.meta.id);
        to.catalog.nodes.insert(node.meta.id, node);
    }
    to.save()
}

pub fn set_trashed(vault: &mut Vault, ids: &[Uuid], trashed: bool) -> Result<()> {
    for id in ids {
        let node = get(vault, id)?;
        // Restoring into a folder that is itself still in the trash would stay hidden.
        let lift = !trashed
            && node.parent.is_some_and(|p| ancestry(vault, p).iter().any(|a| get(vault, a).is_ok_and(|n| n.meta.trashed.is_some())));
        let node = get_mut(vault, id)?;
        node.meta.trashed = trashed.then(now);
        if lift {
            node.parent = None;
        }
        node.meta.touch();
    }
    vault.save()
}

pub fn purge(vault: &mut Vault, ids: &[Uuid]) -> Result<()> {
    let mut objects = Vec::new();
    for id in subtree(vault, ids) {
        if let Some(node) = vault.catalog.nodes.remove(&id) {
            objects.extend(node.versions().iter().map(|v| v.object));
            vault.catalog.tombstones.insert(id, now());
        }
    }
    vault.save()?;
    vault.delete_unreferenced(objects);
    Ok(())
}

pub fn expire_trash(vault: &mut Vault) -> Result<usize> {
    let days = i64::from(vault.catalog.settings.trash_days);
    if days == 0 {
        return Ok(0);
    }
    let cutoff = now() - days * DAY_MS;
    let ids: Vec<Uuid> = vault.catalog.nodes.values().filter(|n| n.meta.trashed.is_some_and(|t| t < cutoff)).map(|n| n.meta.id).collect();
    if !ids.is_empty() {
        purge(vault, &ids)?;
    }
    Ok(ids.len())
}

// ---------- import ----------

fn used_bytes(vault: &Vault) -> u64 {
    vault.catalog.versions().map(|v| v.size).sum()
}

/// Appends a version and drops the oldest beyond what is kept; returns their objects.
fn push_version(node: &mut Node, version: Version, keep: usize) -> Vec<[u8; 16]> {
    node.meta.touch();
    let NodeData::File { versions } = &mut node.data else { return Vec::new() };
    versions.push(version);
    let excess = versions.len().saturating_sub(keep + 1);
    versions.drain(..excess).map(|v| v.object).collect()
}

/// Whether a file is small and text-like enough to index for content search.
fn is_indexable(name: &str, size: u64) -> bool {
    const TEXT: &[&str] = &[
        "txt", "md", "markdown", "csv", "tsv", "json", "yaml", "yml", "toml", "xml", "html", "htm", "log", "ini", "conf", "rs", "py", "js",
        "ts", "tsx", "jsx", "c", "h", "cpp", "java", "go", "sh", "sql", "tex",
    ];
    size <= MAX_INDEXED && name.rsplit_once('.').is_some_and(|(_, ext)| TEXT.contains(&ext.to_ascii_lowercase().as_str()))
}

fn indexable_text(name: &str, path: &Path, size: u64) -> Option<String> {
    if !is_indexable(name, size) {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path).ok()?.take(MAX_INDEXED).read_to_string(&mut text).ok()?;
    Some(text)
}

struct Importer<'a, 'p> {
    vault: &'a mut Vault,
    on_conflict: OnConflict,
    progress: Progress<'p>,
    report: ImportReport,
    quota: u64,
    used: u64,
    vault_root: Option<PathBuf>,
    replaced: Vec<[u8; 16]>,
}

impl Importer<'_, '_> {
    fn skip(&mut self, path: &Path, why: impl Into<String>) {
        self.report.skipped.push((path.display().to_string(), why.into()));
    }

    fn add(&mut self, path: &Path, parent: Option<Uuid>, used_names: &mut HashMap<String, Uuid>, depth: usize) -> Result<()> {
        // `symlink_metadata` so a link is seen as a link and never followed out of the selection.
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                self.skip(path, e.to_string());
                return Ok(());
            }
        };
        let Some(raw_name) = path.file_name() else {
            self.skip(path, "has no name");
            return Ok(());
        };
        let name = match raw_name.to_str().map(safe::name) {
            Some(Ok(n)) => n.to_string(),
            _ => {
                self.skip(path, "the name cannot be stored");
                return Ok(());
            }
        };
        if meta.is_symlink() {
            self.skip(path, "symbolic link (not followed)");
        } else if meta.is_dir() {
            if depth >= MAX_DEPTH {
                self.skip(path, "folders are nested too deeply");
                return Ok(());
            }
            if self.vault_root.as_ref().is_some_and(|root| fs::canonicalize(path).is_ok_and(|p| &p == root)) {
                self.skip(path, "this is the vault itself");
                return Ok(());
            }
            let existing = used_names.get(&name.to_lowercase()).filter(|id| get(self.vault, id).is_ok_and(Node::is_dir)).copied();
            let id = match existing {
                Some(id) if self.on_conflict != OnConflict::KeepBoth => id,
                _ => {
                    let name = safe::free_name(&name, |n| used_names.contains_key(&n.to_lowercase()));
                    let node = new_node(parent, name.clone(), NodeData::Dir);
                    let id = node.meta.id;
                    used_names.insert(name.to_lowercase(), id);
                    self.vault.catalog.nodes.insert(id, node);
                    self.report.folders += 1;
                    id
                }
            };
            let mut entries: Vec<PathBuf> = match fs::read_dir(path) {
                Ok(r) => r.filter_map(|e| e.ok().map(|e| e.path())).collect(),
                Err(e) => {
                    self.skip(path, e.to_string());
                    return Ok(());
                }
            };
            entries.sort();
            let mut inner = siblings(self.vault, Some(id));
            for child in entries {
                self.add(&child, Some(id), &mut inner, depth + 1)?;
            }
        } else if meta.is_file() {
            self.add_file(path, &meta, name, parent, used_names)?;
        } else {
            self.skip(path, "not a regular file (device, socket or pipe)");
        }
        Ok(())
    }

    fn add_file(
        &mut self,
        path: &Path,
        meta: &fs::Metadata,
        name: String,
        parent: Option<Uuid>,
        used_names: &mut HashMap<String, Uuid>,
    ) -> Result<()> {
        let existing = used_names.get(&name.to_lowercase()).filter(|id| get(self.vault, id).is_ok_and(|n| !n.is_dir())).copied();
        if existing.is_some() && self.on_conflict == OnConflict::Skip {
            self.skip(path, "already in the vault");
            return Ok(());
        }
        if self.quota > 0 && self.used.saturating_add(meta.len()) > self.quota {
            self.skip(path, "would exceed the vault's storage limit");
            return Ok(());
        }
        let file = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                self.skip(path, e.to_string());
                return Ok(());
            }
        };
        let mut version = self.vault.write_object(file, self.progress)?;
        version.mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64);
        #[cfg(unix)]
        {
            version.mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
        }
        if self.vault.catalog.settings.index_contents {
            version.text = indexable_text(&name, path, version.size);
        }
        self.report.files += 1;
        self.report.bytes += version.size;
        self.used += version.size;

        match existing {
            Some(id) if self.on_conflict == OnConflict::NewVersion => {
                let keep = self.vault.catalog.settings.versions_kept as usize;
                let node = get_mut(self.vault, &id)?;
                self.replaced.extend(push_version(node, version, keep));
            }
            _ => {
                let name = safe::free_name(&name, |n| used_names.contains_key(&n.to_lowercase()));
                let node = new_node(parent, name.clone(), NodeData::File { versions: vec![version] });
                used_names.insert(name.to_lowercase(), node.meta.id);
                self.vault.catalog.nodes.insert(node.meta.id, node);
            }
        }
        Ok(())
    }
}

/// Copies files and folders from disk into the vault. The originals are left untouched.
/// Symbolic links are never followed; hard links are stored as independent copies.
pub fn import(
    vault: &mut Vault,
    sources: &[PathBuf],
    parent: Option<Uuid>,
    on_conflict: OnConflict,
    progress: Progress,
) -> Result<ImportReport> {
    check_parent(vault, parent)?;
    let quota = vault.catalog.settings.quota_mb.saturating_mul(1 << 20);
    let used = used_bytes(vault);
    let vault_root = fs::canonicalize(vault.dir()).ok();
    let mut names = siblings(vault, parent);
    let before = vault.catalog.clone();
    let mut importer =
        Importer { vault, on_conflict, progress, report: ImportReport::default(), quota, used, vault_root, replaced: Vec::new() };
    let result = sources.iter().try_for_each(|s| importer.add(s, parent, &mut names, 0));
    let Importer { vault, report, replaced, .. } = importer;
    if let Err(e) = result {
        // All or nothing: drop what this import wrote.
        let written: Vec<[u8; 16]> = vault.catalog.versions().map(|v| v.object).collect();
        vault.catalog = before;
        vault.delete_unreferenced(written);
        return Err(e);
    }
    vault.log("files-imported", &format!("{} files", report.files));
    vault.save()?;
    vault.delete_unreferenced(replaced);
    Ok(report)
}

// ---------- single files, for the drive ----------

fn check_free(vault: &Vault, parent: Option<Uuid>, name: &str, except: Option<&Uuid>) -> Result<()> {
    check_parent(vault, parent)?;
    if siblings(vault, parent).get(&name.to_lowercase()).is_some_and(|other| Some(other) != except) {
        return Err(Error::invalid("something with that name already exists here"));
    }
    Ok(())
}

/// A new, empty file.
pub fn create_file(vault: &mut Vault, parent: Option<Uuid>, name: &str) -> Result<Uuid> {
    let name = safe::name(name)?;
    check_free(vault, parent, name, None)?;
    let mut version = vault.write_object(io::empty(), &mut |_| true)?;
    version.mtime = now();
    let node = new_node(parent, name.to_string(), NodeData::File { versions: vec![version] });
    let id = node.meta.id;
    vault.catalog.nodes.insert(id, node);
    vault.save()?;
    Ok(id)
}

/// Stores `contents` as the newest version of a file. With `replace`, the previous newest one is
/// dropped rather than kept in history (it was the empty file just created).
pub fn write_contents(vault: &mut Vault, id: &Uuid, contents: &[u8], replace: bool) -> Result<Version> {
    let node = get(vault, id)?;
    if node.is_dir() || node.meta.trashed.is_some() {
        return Err(Error::NotFound("the file"));
    }
    let (name, mode) = (node.name.clone(), node.current().map_or(0, |v| v.mode));
    let quota = vault.catalog.settings.quota_mb.saturating_mul(1 << 20);
    if quota > 0 && used_bytes(vault).saturating_add(contents.len() as u64) > quota {
        return Err(Error::invalid("that would exceed the vault's storage limit"));
    }
    let mut version = vault.write_object(contents, &mut |_| true)?;
    (version.mtime, version.mode) = (now(), mode);
    if vault.catalog.settings.index_contents && is_indexable(&name, version.size) {
        version.text = std::str::from_utf8(contents).ok().map(str::to_string);
    }
    let keep = vault.catalog.settings.versions_kept as usize;
    let node = get_mut(vault, id)?;
    let mut dropped = Vec::new();
    if replace && let NodeData::File { versions } = &mut node.data {
        dropped.extend(versions.pop().map(|v| v.object));
    }
    dropped.extend(push_version(node, version.clone(), keep));
    vault.save()?;
    vault.delete_unreferenced(dropped);
    Ok(version)
}

/// Gives a file or folder exactly this place and name.
pub fn relocate(vault: &mut Vault, id: &Uuid, parent: Option<Uuid>, name: &str) -> Result<()> {
    let name = safe::name(name)?.to_string();
    check_free(vault, parent, &name, Some(id))?;
    if let Some(p) = parent
        && ancestry(vault, p).contains(id)
    {
        return Err(Error::invalid("a folder cannot be moved into itself"));
    }
    let node = get_mut(vault, id)?;
    (node.parent, node.name) = (parent, name);
    node.meta.touch();
    vault.save()
}

/// Makes the contents of `source` the newest version of `target`, which keeps its history, as
/// when a program saves by renaming a temporary file over the original. `source` is deleted if
/// `discard`, else moved to Trash.
pub fn replace_with(vault: &mut Vault, target: &Uuid, source: &Uuid, discard: bool) -> Result<Version> {
    let version = get(vault, source)?.current().ok_or(Error::NotFound("the file"))?.clone();
    if target == source || get(vault, target)?.is_dir() {
        return Err(Error::invalid("that cannot be replaced"));
    }
    let keep = vault.catalog.settings.versions_kept as usize;
    let mut dropped = push_version(get_mut(vault, target)?, version.clone(), keep);
    if discard {
        if let Some(node) = vault.catalog.nodes.remove(source) {
            dropped.extend(node.versions().iter().map(|v| v.object));
            vault.catalog.tombstones.insert(*source, now());
        }
    } else {
        let node = get_mut(vault, source)?;
        node.meta.trashed = Some(now());
        node.meta.touch();
    }
    vault.save()?;
    vault.delete_unreferenced(dropped);
    Ok(version)
}

// ---------- export ----------

fn restore_times(path: &Path, version: &Version) {
    #[cfg(unix)]
    if version.mode != 0 {
        // Never restore set-id bits; keep the file readable by its owner.
        let _ = fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode((version.mode & 0o777) | 0o600));
    }
    if version.mtime > 0
        && let Ok(f) = fs::File::options().write(true).open(path)
    {
        let _ = f.set_modified(UNIX_EPOCH + Duration::from_millis(version.mtime as u64));
    }
}

/// Writes one version to `target`, which appears only if it decrypted completely.
pub fn export_version(vault: &Vault, version: &Version, target: &Path, progress: Progress) -> Result<()> {
    let mut out = AtomicFile::new(target)?;
    vault.read_object(version, out.file(), progress)?;
    out.commit()?;
    restore_times(target, version);
    Ok(())
}

/// Decrypts files and folders into `dest`. Nothing existing is overwritten.
pub fn export(vault: &mut Vault, ids: &[Uuid], dest: &Path, progress: Progress) -> Result<u64> {
    fs::create_dir_all(dest)?;
    let mut paths: HashMap<Uuid, PathBuf> = HashMap::new();
    let mut count = 0;
    for id in subtree(vault, ids) {
        let node = get(vault, &id)?;
        if node.meta.trashed.is_some() && !ids.contains(&id) {
            continue;
        }
        let parent = match node.parent.and_then(|p| paths.get(&p)) {
            Some(p) if !ids.contains(&id) => p.clone(),
            // A child of a skipped folder is skipped too.
            None if !ids.contains(&id) => continue,
            _ => dest.to_path_buf(),
        };
        let name = safe::free_name(&safe::platform_name(&node.name), |n| fs::symlink_metadata(parent.join(n)).is_ok());
        let target = parent.join(name);
        match node.current() {
            None => {
                fs::create_dir(&target)?;
                paths.insert(id, target);
            }
            Some(version) => {
                export_version(vault, version, &target, progress)?;
                count += 1;
            }
        }
    }
    vault.log("files-exported", &format!("{count} files"));
    vault.save()?;
    Ok(count)
}

// ---------- versions ----------

pub fn versions(vault: &Vault, id: &Uuid) -> Result<Vec<VersionInfo>> {
    let list = get(vault, id)?.versions();
    Ok(list
        .iter()
        .enumerate()
        .rev()
        .map(|(index, v)| VersionInfo { index, size: v.size, added: v.added, mtime: v.mtime, current: index + 1 == list.len() })
        .collect())
}

fn versions_mut<'a>(vault: &'a mut Vault, id: &Uuid) -> Result<&'a mut Vec<Version>> {
    match &mut get_mut(vault, id)?.data {
        NodeData::File { versions } => Ok(versions),
        NodeData::Dir => Err(Error::invalid("folders have no versions")),
    }
}

/// Makes an older version current again, keeping the one it replaces.
pub fn restore_version(vault: &mut Vault, id: &Uuid, index: usize) -> Result<()> {
    let list = versions_mut(vault, id)?;
    if index >= list.len() {
        return Err(Error::NotFound("the version"));
    }
    let version = list.remove(index);
    list.push(version);
    get_mut(vault, id)?.meta.touch();
    vault.save()
}

pub fn delete_version(vault: &mut Vault, id: &Uuid, index: usize) -> Result<()> {
    let list = versions_mut(vault, id)?;
    if index + 1 >= list.len() {
        return Err(Error::invalid("the current version cannot be deleted; delete the file instead"));
    }
    let object = list.remove(index).object;
    get_mut(vault, id)?.meta.touch();
    vault.save()?;
    vault.delete_unreferenced([object]);
    Ok(())
}

// ---------- search and duplicates ----------

pub fn search(vault: &Vault, text: &str) -> Vec<Uuid> {
    let q = Query::parse(text);
    vault
        .catalog
        .nodes
        .values()
        .filter(|n| {
            let ext = n.name.rsplit_once('.').map_or("", |x| x.1);
            let mut texts: Vec<&str> = vec![&n.name, &n.description];
            texts.extend(n.meta.tags.iter().map(String::as_str));
            if let Some(t) = n.current().and_then(|v| v.text.as_deref()) {
                texts.push(t);
            }
            q.matches(
                &texts,
                |k| match k {
                    "type" => vec![if n.is_dir() { "folder".into() } else { ext.into() }],
                    "tag" => n.meta.tags.clone(),
                    _ => vec![],
                },
                n.meta.created,
                n.meta.modified,
            )
        })
        .map(|n| n.meta.id)
        .collect()
}

/// Groups of files with identical contents. Compared inside the unlocked vault only.
pub fn duplicates(vault: &Vault) -> Vec<Vec<Uuid>> {
    let mut by_hash: HashMap<([u8; 32], u64), Vec<Uuid>> = HashMap::new();
    for n in vault.catalog.nodes.values().filter(|n| n.meta.trashed.is_none()) {
        if let Some(v) = n.current() {
            by_hash.entry((v.sha256, v.size)).or_default().push(n.meta.id);
        }
    }
    let mut groups: Vec<Vec<Uuid>> = by_hash.into_values().filter(|g| g.len() > 1).collect();
    groups.sort();
    groups
}

/// Reads at most `limit` bytes of a file into memory, for previews.
pub fn read_into_memory(vault: &Vault, id: &Uuid, limit: u64) -> Result<Vec<u8>> {
    let version = get(vault, id)?.current().ok_or_else(|| Error::invalid("that is a folder"))?;
    if version.size > limit {
        return Err(Error::invalid("the file is too large to preview"));
    }
    let mut out = Vec::with_capacity(version.size as usize);
    vault.open_object(version)?.read_to_end(&mut out).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData => Error::Corrupt("the stored file failed authentication".into()),
        _ => e.into(),
    })?;
    Ok(out)
}

// ---------- removing originals ----------

#[derive(Debug, Default, Serialize)]
pub struct Removed {
    pub removed: u64,
    /// Path and why it was left alone.
    pub kept: Vec<(String, String)>,
}

/// After an import: deletes those originals whose exact contents are in the vault, and leaves
/// everything else. On Unix each file is overwritten once first, which helps on some disks and
/// cannot be relied on (SSDs, copy-on-write filesystems, snapshots and synced folders keep old blocks).
pub fn remove_originals(vault: &Vault, paths: &[PathBuf], progress: Progress) -> Result<Removed> {
    let stored: HashSet<(u64, [u8; 32])> =
        vault.catalog.nodes.values().filter(|n| n.meta.trashed.is_none()).filter_map(|n| n.current()).map(|v| (v.size, v.sha256)).collect();
    let home = fs::canonicalize(vault.dir())?;
    for path in paths {
        if let Ok(path) = fs::canonicalize(path)
            && (path.starts_with(&home) || home.starts_with(&path))
        {
            return Err(Error::invalid("that selection contains the vault itself"));
        }
    }
    let mut report = Removed::default();
    for path in paths {
        remove_tree(path, &stored, &mut report, 0, progress)?;
    }
    Ok(report)
}

fn remove_tree(path: &Path, stored: &HashSet<(u64, [u8; 32])>, report: &mut Removed, depth: usize, progress: Progress) -> Result<()> {
    let keep = |report: &mut Removed, why: String| report.kept.push((path.display().to_string(), why));
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            keep(report, e.to_string());
            return Ok(());
        }
    };
    if meta.is_dir() && depth < MAX_DEPTH {
        for entry in fs::read_dir(path)? {
            remove_tree(&entry?.path(), stored, report, depth + 1, progress)?;
        }
        // Only succeeds if nothing was kept inside.
        let _ = fs::remove_dir(path);
    } else if !meta.is_file() {
        keep(report, "a link or special file".into());
    } else if shared(&meta) {
        keep(report, "it has other hard links, which overwriting would damage".into());
    } else {
        match overwrite_if_stored(path, meta.len(), stored, progress) {
            Ok(true) => report.removed += 1,
            Ok(false) => keep(report, "not in the vault, or changed since it was added".into()),
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(e) => keep(report, e.to_string()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn shared(meta: &fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::nlink(meta) > 1
}

// ponytail: the link count isn't readable here, so these platforms never overwrite (below), which
// leaves other links intact. Read it through the Windows API if overwriting there matters.
#[cfg(not(unix))]
fn shared(_: &fs::Metadata) -> bool {
    false
}

fn overwrite_if_stored(path: &Path, size: u64, stored: &HashSet<(u64, [u8; 32])>, progress: Progress) -> Result<bool> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        if !progress(n as u64) {
            return Err(Error::Cancelled);
        }
    }
    if !stored.contains(&(size, hash.finalize().into())) {
        return Ok(false);
    }
    drop(file);
    if cfg!(unix) {
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        io::copy(&mut io::repeat(0).take(size), &mut file)?;
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::no_progress;
    use crate::vault::tests::{open_pw, options};

    fn tree(root: &Path) {
        fs::create_dir_all(root.join("Financial Documents/2025/empty")).unwrap();
        fs::write(root.join("Financial Documents/2025/tax return.pdf"), b"tax data").unwrap();
        fs::write(root.join("Financial Documents/bank.csv"), "balance,1\n".repeat(20_000)).unwrap();
        fs::write(root.join("outside.txt"), b"not selected").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("outside.txt"), root.join("Financial Documents/link")).unwrap();
    }

    fn names(v: &Vault) -> Vec<String> {
        let mut n: Vec<String> = v.catalog.nodes.values().map(|n| n.name.clone()).collect();
        n.sort();
        n
    }

    fn id_of(v: &Vault, name: &str) -> Uuid {
        v.catalog.nodes.values().find(|n| n.name == name).unwrap().meta.id
    }

    #[test]
    fn import_browse_export_round_trip_without_following_links() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        tree(&src);
        let (mut v, _) = Vault::create(&tmp.path().join("v"), b"pw", &options(), "aaaaaaaa").unwrap();
        let report = import(&mut v, &[src.join("Financial Documents")], None, OnConflict::KeepBoth, &mut no_progress()).unwrap();
        assert_eq!((report.files, report.folders), (2, 3));
        #[cfg(unix)]
        assert!(report.skipped.len() == 1 && report.skipped[0].1.contains("symbolic link"));
        assert_eq!(names(&v), ["2025", "Financial Documents", "bank.csv", "empty", "tax return.pdf"]);
        assert!(src.join("Financial Documents/bank.csv").exists());
        drop(v);

        let mut v = open_pw(&tmp.path().join("v"), "pw").unwrap();
        let out = tmp.path().join("out");
        let root = id_of(&v, "Financial Documents");
        assert_eq!(export(&mut v, &[root], &out, &mut no_progress()).unwrap(), 2);
        assert_eq!(fs::read(out.join("Financial Documents/2025/tax return.pdf")).unwrap(), b"tax data");
        assert!(out.join("Financial Documents/2025/empty").is_dir());
        // A second export never overwrites.
        export(&mut v, &[root], &out, &mut no_progress()).unwrap();
        assert!(out.join("Financial Documents (2)").is_dir());
    }

    #[test]
    fn organise_trash_and_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut v, _) = Vault::create(&tmp.path().join("v"), b"pw", &options(), "aaaaaaaa").unwrap();
        let file = tmp.path().join("notes.txt");
        fs::write(&file, b"one").unwrap();
        v.catalog.settings.index_contents = true;
        import(&mut v, std::slice::from_ref(&file), None, OnConflict::KeepBoth, &mut no_progress()).unwrap();
        fs::write(&file, b"two words").unwrap();
        import(&mut v, std::slice::from_ref(&file), None, OnConflict::NewVersion, &mut no_progress()).unwrap();
        let id = id_of(&v, "notes.txt");
        assert_eq!(versions(&v, &id).unwrap().len(), 2);
        assert_eq!(search(&v, "words"), [id]);
        assert_eq!(search(&v, "type:txt"), [id]);
        restore_version(&mut v, &id, 0).unwrap();
        assert_eq!(read_into_memory(&v, &id, 100).unwrap(), b"one");
        delete_version(&mut v, &id, 0).unwrap();
        assert!(delete_version(&mut v, &id, 0).is_err());

        let folder = make_folder(&mut v, None, "box").unwrap();
        let sub = make_folder(&mut v, Some(folder), "sub").unwrap();
        assert!(move_to(&mut v, &[folder], Some(sub)).is_err());
        assert!(make_folder(&mut v, None, "BOX").is_err());
        assert!(make_folder(&mut v, None, "../evil").is_err());
        move_to(&mut v, &[id], Some(sub)).unwrap();
        duplicate(&mut v, &[folder], None, &mut no_progress()).unwrap();
        assert!(names(&v).contains(&"box (2)".to_string()));
        assert_eq!(duplicates(&v).len(), 1);
        set_trashed(&mut v, &[folder], true).unwrap();
        purge(&mut v, &[folder]).unwrap();
        assert!(get(&v, &id).is_err());
        let report = v.check(&mut no_progress()).unwrap();
        assert!(report.is_healthy() && report.unreferenced.is_empty(), "{report:?}");
    }

    #[test]
    fn a_cancelled_import_leaves_nothing_behind() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        tree(&src);
        let (mut v, _) = Vault::create(&tmp.path().join("v"), b"pw", &options(), "aaaaaaaa").unwrap();
        let mut seen = 0;
        let mut stop_late = |n: u64| {
            seen += n;
            seen < 100_000
        };
        assert!(matches!(import(&mut v, &[src], None, OnConflict::KeepBoth, &mut stop_late), Err(Error::Cancelled)));
        assert!(v.catalog.nodes.is_empty());
        let report = v.check(&mut no_progress()).unwrap();
        assert!(report.unreferenced.is_empty() && report.interrupted.is_empty(), "{report:?}");
    }

    #[test]
    fn only_stored_originals_are_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        for (name, body) in [("same.txt", "one"), ("sub/also.txt", "two"), ("changed.txt", "three"), ("linked.txt", "four")] {
            fs::write(src.join(name), body).unwrap();
        }
        let (mut v, _) = Vault::create(&tmp.path().join("v"), b"pw", &options(), "aaaaaaaa").unwrap();
        import(&mut v, std::slice::from_ref(&src), None, OnConflict::KeepBoth, &mut no_progress()).unwrap();
        fs::write(src.join("changed.txt"), "edited").unwrap();
        fs::write(src.join("new.txt"), "never added").unwrap();
        fs::hard_link(src.join("linked.txt"), tmp.path().join("elsewhere")).unwrap();

        let report = remove_originals(&v, std::slice::from_ref(&src), &mut no_progress()).unwrap();
        assert!(!src.join("same.txt").exists() && !src.join("sub").exists());
        assert!(src.join("changed.txt").exists() && src.join("new.txt").exists());
        // Unix keeps the hard-linked file; elsewhere it is deleted without being overwritten.
        let expected = if cfg!(unix) { (2, 3) } else { (3, 2) };
        assert_eq!((report.removed, report.kept.len()), expected);
        assert_eq!(fs::read_to_string(tmp.path().join("elsewhere")).unwrap(), "four");
        assert!(remove_originals(&v, &[tmp.path().to_path_buf()], &mut no_progress()).is_err());
    }
}
