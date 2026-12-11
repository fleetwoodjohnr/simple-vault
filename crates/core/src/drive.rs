//! A read-only, numbered snapshot of a vault's files, for showing them as a drive.
//!
//! It holds its own copy of the file keys, so reading never waits on the vault and dropping the
//! tree forgets them. Changes made after the snapshot do not appear in it.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::path::PathBuf;

use simple_vault_crypto::SealedReader;

use crate::model::{Node, Version};
use crate::vault::{Vault, open_sealed};
use crate::{Error, Result, safe};

/// The top folder's number. Entries are numbered from here.
pub const ROOT: u64 = 1;

pub struct Entry {
    pub parent: u64,
    pub size: u64,
    /// Milliseconds since 1970.
    pub modified: i64,
    pub children: BTreeMap<String, u64>,
    file: Option<(PathBuf, Version)>,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.file.is_none()
    }
}

pub struct Tree(Vec<Entry>);

impl Tree {
    /// Everything in the vault that is not in the Trash.
    pub fn snapshot(vault: &Vault) -> Tree {
        let mut inside: HashMap<_, Vec<&Node>> = HashMap::new();
        for node in vault.catalog.nodes.values().filter(|n| n.meta.trashed.is_none()) {
            inside.entry(node.parent).or_default().push(node);
        }
        let mut out = vec![Entry { parent: ROOT, size: 0, modified: 0, children: BTreeMap::new(), file: None }];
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
                out.push(Entry {
                    parent: number,
                    size: file.as_ref().map_or(0, |(_, v)| v.size),
                    modified: file.as_ref().map(|(_, v)| v.mtime).filter(|m| *m > 0).unwrap_or(node.meta.modified),
                    children: BTreeMap::new(),
                    file,
                });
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

    /// Random access to a file's contents; every chunk is authenticated as it is read.
    pub fn open(&self, number: u64) -> Result<SealedReader<File>> {
        let (path, version) = self.get(number).and_then(|e| e.file.as_ref()).ok_or(Error::NotFound("the file"))?;
        open_sealed(path, version)
    }
}
