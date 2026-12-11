//! A numbered snapshot of a vault's files, for showing them as a drive.
//!
//! It holds its own copy of the file keys, so reading never waits on the vault and dropping the
//! tree forgets them. Changes made through the tree appear in it; changes made elsewhere after
//! the snapshot do not.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::path::PathBuf;

use simple_vault_crypto::SealedReader;

use uuid::Uuid;

use crate::model::{Node, Version};
use crate::vault::{Vault, open_sealed};
use crate::{Error, Result, files, safe};

/// The top folder's number. Entries are numbered from here.
pub const ROOT: u64 = 1;

pub struct Entry {
    pub parent: u64,
    pub size: u64,
    /// Milliseconds since 1970.
    pub modified: i64,
    pub children: BTreeMap<String, u64>,
    file: Option<(PathBuf, Version)>,
    /// `None` for the top folder.
    node: Option<Uuid>,
    /// Created through this tree, so possibly a program's temporary file.
    made_here: bool,
    /// Created through this tree and never written: its one version is not worth keeping.
    fresh: bool,
}

impl Entry {
    fn new(parent: u64, modified: i64, node: Option<Uuid>, file: Option<(PathBuf, Version)>) -> Entry {
        let size = file.as_ref().map_or(0, |(_, v)| v.size);
        let modified = file.as_ref().map(|(_, v)| v.mtime).filter(|m| *m > 0).unwrap_or(modified);
        Entry { parent, size, modified, children: BTreeMap::new(), file, node, made_here: false, fresh: false }
    }

    pub fn is_dir(&self) -> bool {
        self.file.is_none()
    }
}

pub struct Tree(Vec<Entry>);

/// Names programs give to files that only exist while they work.
fn is_temporary(name: &str) -> bool {
    name.starts_with('.')
        || name.ends_with('~')
        || name.ends_with(".tmp")
        || name.ends_with("-journal")
        || (name.starts_with('#') && name.ends_with('#'))
}

impl Tree {
    /// Everything in the vault that is not in the Trash.
    pub fn snapshot(vault: &Vault) -> Tree {
        let mut inside: HashMap<_, Vec<&Node>> = HashMap::new();
        for node in vault.catalog.nodes.values().filter(|n| n.meta.trashed.is_none()) {
            inside.entry(node.parent).or_default().push(node);
        }
        let mut out = vec![Entry::new(ROOT, 0, None, None)];
        // Walking down from the top never reaches a loop or the contents of a trashed folder.
        let mut queue = VecDeque::from([(None, ROOT)]);
        while let Some((folder, number)) = queue.pop_front() {
            let mut taken = HashSet::new();
            for node in inside.get(&folder).into_iter().flatten() {
                // A name that cannot be a file name could only come from a damaged or hostile copy.
                let Ok(name) = safe::name(&node.name) else { continue };
                let name = safe::free_name(name, |n| taken.contains(n));
                taken.insert(name.clone());
                let file = node.current().map(|v| (vault.object_path(&v.object), v.clone()));
                let child = out.len() as u64 + ROOT;
                out.push(Entry::new(number, node.meta.modified, Some(node.meta.id), file));
                out[(number - ROOT) as usize].children.insert(name, child);
                if node.is_dir() {
                    queue.push_back((Some(node.meta.id), child));
                }
            }
        }
        Tree(out)
    }

    pub fn get(&self, number: u64) -> Option<&Entry> {
        self.0.get(usize::try_from(number.checked_sub(ROOT)?).ok()?)
    }

    pub fn name(&self, number: u64) -> Option<&str> {
        let parent = self.get(self.get(number)?.parent)?;
        parent.children.iter().find(|(_, n)| **n == number).map(|(name, _)| name.as_str())
    }

    /// Random access to a file's contents; every chunk is authenticated as it is read.
    pub fn open(&self, number: u64) -> Result<SealedReader<File>> {
        let (path, version) = self.get(number).and_then(|e| e.file.as_ref()).ok_or(Error::NotFound("the file"))?;
        open_sealed(path, version)
    }

    fn entry(&mut self, number: u64) -> Result<&mut Entry> {
        number.checked_sub(ROOT).and_then(|i| self.0.get_mut(usize::try_from(i).ok()?)).ok_or(Error::NotFound("the file"))
    }

    /// The vault's folder behind a folder here (`None` is the top).
    fn folder(&self, number: u64) -> Result<Option<Uuid>> {
        self.get(number).filter(|e| e.is_dir()).map(|e| e.node).ok_or(Error::NotFound("the folder"))
    }

    fn child(&self, parent: u64, name: &str) -> Option<u64> {
        self.get(parent)?.children.get(name).copied()
    }

    /// The vault refuses names that differ only in case, so a new one must be free either way.
    pub fn name_taken(&self, parent: u64, name: &str, except: Option<u64>) -> bool {
        let name = name.to_lowercase();
        self.get(parent).is_some_and(|e| e.children.iter().any(|(n, at)| Some(*at) != except && n.to_lowercase() == name))
    }

    /// A new empty file or folder.
    pub fn create(&mut self, vault: &mut Vault, parent: u64, name: &str, folder: bool) -> Result<u64> {
        let inside = self.folder(parent)?;
        let id = if folder { files::make_folder(vault, inside, name)? } else { files::create_file(vault, inside, name)? };
        let node = files::get(vault, &id)?;
        // `make_folder` trims the name.
        let name = node.name.clone();
        let file = node.current().map(|v| (vault.object_path(&v.object), v.clone()));
        let mut entry = Entry::new(parent, node.meta.modified, Some(id), file);
        (entry.made_here, entry.fresh) = (true, !folder);
        self.0.push(entry);
        let number = self.0.len() as u64 - 1 + ROOT;
        self.entry(parent)?.children.insert(name, number);
        Ok(number)
    }

    fn set_file(&mut self, vault: &Vault, number: u64, version: Version) -> Result<()> {
        let entry = self.entry(number)?;
        (entry.size, entry.modified, entry.fresh) = (version.size, version.mtime, false);
        entry.file = Some((vault.object_path(&version.object), version));
        Ok(())
    }

    /// Stores a file's new contents as its newest version.
    pub fn save(&mut self, vault: &mut Vault, number: u64, contents: &[u8]) -> Result<()> {
        let entry = self.entry(number)?;
        let (id, fresh) = (entry.node.filter(|_| entry.file.is_some()).ok_or(Error::NotFound("the file"))?, entry.fresh);
        let version = files::write_contents(vault, &id, contents, fresh)?;
        self.set_file(vault, number, version)
    }

    /// Moves a file or an empty folder to Trash. Temporary and backup files a program made here
    /// are deleted outright, so that its temporary files do not pile up there.
    pub fn remove(&mut self, vault: &mut Vault, parent: u64, name: &str) -> Result<()> {
        let number = self.child(parent, name).ok_or(Error::NotFound("the file"))?;
        let entry = self.entry(number)?;
        let id = entry.node.ok_or(Error::NotFound("the file"))?;
        if !entry.children.is_empty() {
            return Err(Error::invalid("the folder is not empty"));
        }
        if entry.made_here && is_temporary(name) {
            files::purge(vault, &[id])?;
        } else {
            files::set_trashed(vault, &[id], true)?;
        }
        self.entry(parent)?.children.remove(name);
        Ok(())
    }

    /// Moves or renames. Renaming a file over another gives that file the new contents.
    pub fn rename(&mut self, vault: &mut Vault, parent: u64, name: &str, new_parent: u64, new_name: &str) -> Result<()> {
        let number = self.child(parent, name).ok_or(Error::NotFound("the file"))?;
        let target = self.child(new_parent, new_name);
        if target == Some(number) {
            return Ok(());
        }
        let source = self.entry(number)?;
        let (id, is_dir, made_here) = (source.node.ok_or(Error::NotFound("the file"))?, source.is_dir(), source.made_here);
        let inside = self.folder(new_parent)?;
        match target {
            Some(over) => {
                let existing = self.entry(over)?;
                if is_dir || existing.is_dir() {
                    return Err(Error::invalid("a folder cannot be replaced"));
                }
                let kept = existing.node.ok_or(Error::NotFound("the file"))?;
                let version = files::replace_with(vault, &kept, &id, made_here)?;
                // The name now leads to the number that was renamed onto it.
                self.entry(number)?.node = Some(kept);
                self.set_file(vault, number, version)?;
            }
            None => files::relocate(vault, &id, inside, new_name)?,
        }
        self.entry(parent)?.children.remove(name);
        self.entry(number)?.parent = new_parent;
        self.entry(new_parent)?.children.insert(new_name.to_string(), number);
        Ok(())
    }
}
