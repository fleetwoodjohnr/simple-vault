//! Opening, browsing and extracting encrypted packages.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use simple_vault_core::Zeroizing;
use simple_vault_core::crypto::{Kdf, Key, read_keyfile};
use simple_vault_core::package::{self, EntryInfo, Package};
use tauri::ipc::Response;
use tauri::{AppHandle, Manager, State};

use crate::ops::Operation;
use crate::picks::Picks;
use crate::{CmdError, CmdResult, blocking, locked};

const PREVIEW_LIMIT: u64 = 100 << 20;

type Open = HashMap<u32, Arc<Mutex<Package>>>;

#[derive(Default)]
pub struct Packages {
    /// Last handle given out, and the open packages.
    inner: Mutex<(u32, Open)>,
}

impl Packages {
    pub fn get(&self, handle: u32) -> CmdResult<Arc<Mutex<Package>>> {
        locked(&self.inner).1.get(&handle).cloned().ok_or_else(|| CmdError::new("locked", "the package is closed"))
    }

    /// Closes every package, wiping their keys. Whether there was one.
    pub fn close_all(&self) -> bool {
        !std::mem::take(&mut locked(&self.inner).1).is_empty()
    }

    fn add(&self, p: Package) -> u32 {
        let mut g = locked(&self.inner);
        g.0 += 1;
        let handle = g.0;
        g.1.insert(handle, Arc::new(Mutex::new(p)));
        handle
    }
}

pub fn keyfile(picks: &Picks, token: Option<u32>) -> CmdResult<Option<Key>> {
    match token {
        Some(t) => Ok(Some(read_keyfile(std::fs::File::open(picks.path(t)?)?)?)),
        None => Ok(None),
    }
}

#[derive(Serialize)]
pub struct Peek {
    cipher: &'static str,
    kdf: Option<Kdf>,
    keyfile: bool,
    single_file: bool,
}

#[tauri::command]
pub fn package_peek(picks: State<'_, Picks>, token: u32) -> CmdResult<Peek> {
    let h = package::peek(&picks.path(token)?)?;
    Ok(Peek {
        cipher: h.cipher.name(),
        kdf: h.slots.first().and_then(|s| s.kdf),
        keyfile: h.needs_keyfile(),
        single_file: h.kind == package::Kind::File,
    })
}

#[derive(Serialize)]
pub struct Opened {
    handle: u32,
    entries: Vec<EntryInfo>,
    cipher: &'static str,
    compressed: bool,
}

fn describe(handle: u32, p: &Package) -> Opened {
    Opened { handle, entries: p.entries(), cipher: p.header.cipher.name(), compressed: p.header.compression != package::Compression::None }
}

#[tauri::command]
pub async fn package_open(app: AppHandle, token: u32, password: String, keyfile_token: Option<u32>) -> CmdResult<Opened> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let picks = app.state::<Picks>();
        let key = keyfile(&picks, keyfile_token)?;
        let p = Package::open(&picks.path(token)?, password.as_bytes(), key.as_ref())?;
        let entries = p.entries();
        let (cipher, compressed) = (p.header.cipher.name(), p.header.compression != package::Compression::None);
        let handle = app.state::<Packages>().add(p);
        Ok(Opened { handle, entries, cipher, compressed })
    })
    .await
}

#[tauri::command]
pub fn package_close(packages: State<'_, Packages>, handle: u32) {
    locked(&packages.inner).1.remove(&handle);
}

#[tauri::command]
pub async fn package_verify(app: AppHandle, handle: u32, op: u32) -> CmdResult<u64> {
    blocking(move || {
        let p = app.state::<Packages>().get(handle)?;
        let mut p = locked(&p);
        let total = p.extracted_size(None);
        let mut operation = Operation::start(&app, op, total);
        Ok(p.verify(&mut operation.callback())?)
    })
    .await
}

/// Extracts the chosen entries (all if `indices` is `None`) into a picked folder.
#[tauri::command]
pub async fn package_extract(app: AppHandle, handle: u32, indices: Option<Vec<usize>>, dest: u32, op: u32) -> CmdResult<u64> {
    blocking(move || {
        let dest = app.state::<Picks>().path(dest)?;
        let p = app.state::<Packages>().get(handle)?;
        let mut p = locked(&p);
        let total = p.extracted_size(indices.as_deref());
        let mut operation = Operation::start(&app, op, total);
        Ok(p.extract(indices.as_deref(), &dest, &mut operation.callback())?)
    })
    .await
}

/// One file's contents for the built-in preview. Held in memory only.
#[tauri::command]
pub async fn package_preview(app: AppHandle, handle: u32, index: usize) -> CmdResult<Response> {
    blocking(move || {
        let p = app.state::<Packages>().get(handle)?;
        let bytes = locked(&p).read_into_memory(index, PREVIEW_LIMIT)?;
        Ok(Response::new(bytes))
    })
    .await
}

#[tauri::command]
pub async fn package_change_password(app: AppHandle, handle: u32, password: String, keyfile_token: Option<u32>) -> CmdResult<Opened> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let key = keyfile(&app.state::<Picks>(), keyfile_token)?;
        let p = app.state::<Packages>().get(handle)?;
        let mut p = locked(&p);
        let kdf = p.header.slots.first().and_then(|s| s.kdf).ok_or_else(|| CmdError::invalid("unknown package"))?;
        p.change_password(password.as_bytes(), key.as_ref(), kdf)?;
        Ok(describe(handle, &p))
    })
    .await
}

/// Editable packages: add picked files and remove entries.
#[tauri::command]
pub async fn package_edit(app: AppHandle, handle: u32, remove: Vec<usize>, add: Option<u32>, op: u32) -> CmdResult<Opened> {
    blocking(move || {
        let paths = match add {
            Some(t) => app.state::<Picks>().paths(t)?,
            None => Vec::new(),
        };
        let (sources, _) = package::sources_from_disk(&paths)?;
        let p = app.state::<Packages>().get(handle)?;
        let mut p = locked(&p);
        let mut operation = Operation::start(&app, op, crate::ops::disk_size(&paths));
        p.edit(&remove, &sources, &mut operation.callback())?;
        Ok(describe(handle, &p))
    })
    .await
}
