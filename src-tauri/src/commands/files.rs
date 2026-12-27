//! Files inside vaults, and creating encrypted packages.

use serde::{Deserialize, Serialize};
use simple_vault_core::files::{self, ImportReport, NodeInfo, OnConflict, VersionInfo};
use simple_vault_core::package::{self, Compression, Kind};
use simple_vault_core::{Uuid, Zeroizing};
use simple_vault_shell::ops::{Operation, disk_size};
use simple_vault_shell::packages::keyfile;
use simple_vault_shell::picks::Picks;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::ipc::Response;
use tauri::{AppHandle, Manager, State};

use super::items::gate;
use super::vaults::{Reauth, Strength};
use crate::state::AppState;

const PREVIEW_LIMIT: u64 = 100 << 20;

#[tauri::command]
pub fn files_list(state: State<'_, AppState>, id: String) -> CmdResult<Vec<NodeInfo>> {
    state.with(&id, |v| Ok(files::list(v)))
}

#[tauri::command]
pub async fn folder_new(app: AppHandle, id: String, parent: Option<Uuid>, name: String) -> CmdResult<Uuid> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::make_folder(v, parent, &name)?))).await
}

#[tauri::command]
pub async fn node_rename(app: AppHandle, id: String, node: Uuid, name: String) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::rename(v, &node, &name)?))).await
}

#[tauri::command]
pub async fn node_details(app: AppHandle, id: String, node: Uuid, description: String, tags: Vec<String>, favorite: bool) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::set_details(v, &node, &description, &tags, favorite)?))).await
}

#[tauri::command]
pub async fn node_move(app: AppHandle, id: String, ids: Vec<Uuid>, parent: Option<Uuid>) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::move_to(v, &ids, parent)?))).await
}

#[tauri::command]
pub async fn node_duplicate(app: AppHandle, id: String, ids: Vec<Uuid>, parent: Option<Uuid>, op: u32) -> CmdResult<()> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            let mut operation = Operation::start(&app, op, 0);
            Ok(files::duplicate(v, &ids, parent, &mut operation.callback())?)
        })
    })
    .await
}

#[tauri::command]
pub async fn node_trash(app: AppHandle, id: String, ids: Vec<Uuid>, trashed: bool) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::set_trashed(v, &ids, trashed)?))).await
}

#[tauri::command]
pub async fn node_purge(app: AppHandle, id: String, ids: Vec<Uuid>) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::purge(v, &ids)?))).await
}

/// Copies picked or dropped files and folders into the vault. Originals are not touched.
#[tauri::command]
pub async fn files_import(
    app: AppHandle,
    id: String,
    token: u32,
    parent: Option<Uuid>,
    on_conflict: OnConflict,
    op: u32,
) -> CmdResult<ImportReport> {
    blocking(move || {
        let paths = app.state::<Picks>().paths(token)?;
        app.state::<AppState>().with(&id, |v| {
            let mut operation = Operation::start(&app, op, disk_size(&paths));
            Ok(files::import(v, &paths, parent, on_conflict, &mut operation.callback())?)
        })
    })
    .await
}

/// Deletes the picked originals whose exact contents are now in the vault; nothing else.
#[tauri::command]
pub async fn files_remove_originals(app: AppHandle, id: String, token: u32, op: u32) -> CmdResult<files::Removed> {
    blocking(move || {
        let paths = app.state::<Picks>().paths(token)?;
        app.state::<AppState>().with(&id, |v| {
            let mut operation = Operation::start(&app, op, disk_size(&paths));
            Ok(files::remove_originals(v, &paths, &mut operation.callback())?)
        })
    })
    .await
}

#[tauri::command]
pub async fn files_export(app: AppHandle, id: String, ids: Vec<Uuid>, dest: u32, op: u32, auth: Option<Reauth>) -> CmdResult<u64> {
    blocking(move || {
        let dest = app.state::<Picks>().path(dest)?;
        app.state::<AppState>().with(&id, |v| {
            gate(&app, v, auth.as_ref())?;
            let total = files::subtree(v, &ids).iter().filter_map(|n| files::get(v, n).ok()?.current().map(|x| x.size)).sum();
            let mut operation = Operation::start(&app, op, total);
            Ok(files::export(v, &ids, &dest, &mut operation.callback())?)
        })
    })
    .await
}

#[tauri::command]
pub async fn file_preview(app: AppHandle, id: String, node: Uuid, auth: Option<Reauth>) -> CmdResult<Response> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            gate(&app, v, auth.as_ref())?;
            Ok(Response::new(files::read_into_memory(v, &node, PREVIEW_LIMIT)?))
        })
    })
    .await
}

#[tauri::command]
pub fn file_versions(state: State<'_, AppState>, id: String, node: Uuid) -> CmdResult<Vec<VersionInfo>> {
    state.with(&id, |v| Ok(files::versions(v, &node)?))
}

#[tauri::command]
pub async fn version_restore(app: AppHandle, id: String, node: Uuid, index: usize) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::restore_version(v, &node, index)?))).await
}

#[tauri::command]
pub async fn version_delete(app: AppHandle, id: String, node: Uuid, index: usize) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(files::delete_version(v, &node, index)?))).await
}

#[tauri::command]
pub fn files_duplicates(state: State<'_, AppState>, id: String) -> CmdResult<Vec<Vec<Uuid>>> {
    state.with(&id, |v| Ok(files::duplicates(v)))
}

#[derive(Debug, Deserialize)]
pub struct NewPackage {
    /// Picked or dropped files; otherwise `nodes` from `vault`.
    source: Option<u32>,
    vault: Option<String>,
    #[serde(default)]
    nodes: Vec<Uuid>,
    output: u32,
    password: Zeroizing<String>,
    keyfile: Option<u32>,
    strength: Strength,
    compression: Compression,
    single_file: bool,
    volume_mb: Option<u64>,
}

#[derive(Serialize)]
pub struct Packed {
    path: String,
    files: usize,
    skipped: Vec<String>,
}

/// Creates a package and verifies it by reading it back.
#[tauri::command]
pub async fn package_create(app: AppHandle, package: NewPackage, op: u32, auth: Option<Reauth>) -> CmdResult<Packed> {
    blocking(move || {
        let picks = app.state::<Picks>();
        let (cipher, kdf) = package.strength.get()?;
        let key = keyfile(&picks, package.keyfile)?;
        let mut output = picks.path(package.output)?;
        let extension = if package.single_file { "svfile" } else { "svpack" };
        if output.extension().is_none_or(|e| e != extension) {
            let mut name = output.into_os_string();
            name.push(format!(".{extension}"));
            output = name.into();
        }
        let options = package::Options {
            password: package.password.as_bytes(),
            keyfile: key.as_ref(),
            cipher,
            kdf,
            compression: package.compression,
            kind: if package.single_file { Kind::File } else { Kind::Pack },
            volume_size: package.volume_mb.filter(|m| *m > 0).map(|m| m.saturating_mul(1 << 20)),
        };
        let finish = |files: usize, skipped| Packed { path: output.display().to_string(), files, skipped };
        match (package.source, &package.vault) {
            (Some(token), _) => {
                let paths = picks.paths(token)?;
                let (sources, skipped) = package::sources_from_disk(&paths)?;
                // Encrypted once, verified once.
                let mut operation = Operation::start(&app, op, disk_size(&paths) * 2);
                package::create(&output, &sources, &options, &mut operation.callback())?;
                Ok(finish(sources.iter().filter(|s| s.open.is_some()).count(), skipped))
            }
            (None, Some(id)) => app.state::<AppState>().with(id, |v| {
                // The package opens with a password of its own.
                gate(&app, v, auth.as_ref())?;
                let sources = package::sources_from_vault(v, &package.nodes)?;
                let total: u64 =
                    files::subtree(v, &package.nodes).iter().filter_map(|n| files::get(v, n).ok()?.current().map(|x| x.size)).sum();
                let mut operation = Operation::start(&app, op, total * 2);
                package::create(&output, &sources, &options, &mut operation.callback())?;
                let count = sources.iter().filter(|s| s.open.is_some()).count();
                drop(sources);
                v.log("files-exported", &format!("{count} files into a package"));
                v.save()?;
                Ok(finish(count, Vec::new()))
            }),
            _ => Err(CmdError::invalid("choose what to put in the package")),
        }
    })
    .await
}
