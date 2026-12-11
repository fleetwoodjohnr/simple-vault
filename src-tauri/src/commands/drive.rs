//! Showing a vault's files as a drive.

use std::path::{Path, PathBuf};

use serde::Serialize;
use simple_vault_core::drive::Tree;
use simple_vault_core::vault::Vault;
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
        let access = writable.then(|| {
            let (app, id) = (app.clone(), id.clone());
            Box::new(move |change: &mut dyn FnMut(&mut Vault) -> simple_vault_core::Result<()>| {
                // `try_with`: a drive must never make anything wait.
                app.state::<AppState>().try_with(&id, |v| Ok(change(v)?))?;
                let _ = app.emit("changed", ());
                Ok(())
            }) as Access
        });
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
        if app.state::<Drives>().unsaved(&id) {
            return Err(CmdError::invalid(
                "a program is still saving to the drive; close the file there first, or lock the vault to discard it",
            ));
        }
        app.state::<Drives>().close(Some(&[id]));
        Ok(())
    })
    .await
}
