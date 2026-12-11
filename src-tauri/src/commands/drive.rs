//! Showing a vault's files as a drive.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Serialize;
use simple_vault_core::drive::Tree;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_opener::OpenerExt;

use super::vaults::Reauth;
use crate::drive::{Access, Drives, available};
use crate::state::AppState;

#[derive(Serialize)]
pub struct DriveStatus {
    available: bool,
    path: Option<PathBuf>,
}

/// In the session's runtime folder (in memory, owner-only), for portable copies too: their own
/// folder may well be on a USB stick or in a synced folder. Tests keep to theirs.
pub fn root(state: &AppState) -> PathBuf {
    let isolated = std::env::var_os("SIMPLE_VAULT_HOME").is_some();
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !isolated && Path::new(d).is_absolute()) {
        Some(runtime) => Path::new(&runtime).join("simple-vault").join("drives"),
        None => state.paths.data.join("drives"),
    }
}

#[tauri::command]
pub fn drive_get(app: AppHandle, id: String) -> DriveStatus {
    DriveStatus { available: available(), path: app.state::<Drives>().path(&id) }
}

fn access(app: &AppHandle, id: &str) -> Access {
    let (changing, losing, id) = (app.clone(), app.clone(), id.to_string());
    let refreshing = Arc::new(AtomicBool::new(false));
    Access {
        change: Box::new(move |change| {
            let state = changing.state::<AppState>();
            // `try_with`: a drive must never make anything wait.
            state.try_with(&id, |v| Ok(change(v)?))?;
            // Saving is use; programs that only look around a drive do not save.
            state.active();
            // One refresh for a burst of saves, so that the window is not forever reading.
            if !refreshing.swap(true, Ordering::SeqCst) {
                let (app, refreshing) = (changing.clone(), refreshing.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(500));
                    refreshing.store(false, Ordering::SeqCst);
                    let _ = app.emit("changed", ());
                });
            }
            Ok(())
        }),
        // The name stays out of the notification; closing the drive lists it inside the app.
        lost: Box::new(move |_| {
            crate::notify(&losing, "A file could not be saved into the vault. Save it again, or close the drive to retry.");
        }),
    }
}

#[tauri::command]
pub async fn drive_open(app: AppHandle, id: String, writable: bool, auth: Option<Reauth>) -> CmdResult<PathBuf> {
    blocking(move || {
        if !available() {
            return Err(CmdError::invalid("drives need Linux with fuse3, outside Flatpak"));
        }
        let state = app.state::<AppState>();
        let name = state.config().vaults.iter().find(|v| v.id == id).map(|v| v.name()).unwrap_or_default();
        // Vaults that ask for the password to show a secret ask for it to show every file.
        state.try_with(&id, |v| match (&auth, v.catalog.settings.reauth_reveal) {
            (_, false) => Ok(()),
            (Some(auth), true) => auth.check(&app, v).map(drop),
            (None, true) => Err(CmdError::new("reauth", "confirm your password to open the files as a drive")),
        })?;
        let access = writable.then(|| access(&app, &id));
        app.state::<Drives>().open(&id, &root(&state), &name, access, || state.try_with(&id, |v| Ok(Tree::snapshot(v))))
    })
    .await
}

#[tauri::command]
pub async fn drive_show(app: AppHandle, id: String) -> CmdResult<()> {
    let path = app.state::<Drives>().path(&id).ok_or_else(|| CmdError::invalid("the drive is closed"))?;
    app.opener().open_path(path.to_string_lossy(), None::<&str>).map_err(|e| CmdError::new("io", e.to_string()))
}

#[tauri::command]
pub async fn drive_close(app: AppHandle, id: String) -> CmdResult<()> {
    blocking(move || {
        let unsaved = app.state::<Drives>().unsaved(&id);
        if !unsaved.is_empty() {
            let files = unsaved.join(", ");
            return Err(CmdError::invalid(format!(
                "not saved yet: {files}. Close it in the program using it, or lock the vault to discard it."
            )));
        }
        app.state::<Drives>().close(Some(&[id]));
        Ok(())
    })
    .await
}
