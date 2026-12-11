//! Manual and scheduled backups, previews and restores.

use std::path::Path;

use serde::{Deserialize, Serialize};
use simple_vault_core::backup::{self, BackupEntry, Preview};
use simple_vault_core::config::BackupPlan;
use simple_vault_core::crypto::{Factors, SlotKind, parse_recovery_code};
use simple_vault_core::{Zeroizing, now, safe};
use simple_vault_shell::ops::Operation;
use simple_vault_shell::packages::keyfile;
use simple_vault_shell::picks::Picks;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager, State};

use crate::state::AppState;

/// Backs up into the picked destination: a `.svbackup` file, or an incremental folder.
#[tauri::command]
pub async fn backup_now(app: AppHandle, id: String, dest: u32, incremental: bool, op: u32) -> CmdResult<String> {
    blocking(move || {
        let mut dest = app.state::<Picks>().path(dest)?;
        let state = app.state::<AppState>();
        let keep = state.config().vault(&id)?.backup.keep as usize;
        let made = state.with(&id, |v| {
            let mut operation = Operation::start(&app, op, v.disk_usage());
            if incremental {
                return Ok(backup::incremental(v, &dest, keep, &mut operation.callback())?);
            }
            if dest.extension().is_none_or(|e| e != "svbackup") {
                let mut name = dest.clone().into_os_string();
                name.push(".svbackup");
                dest = name.into();
            }
            backup::full(v, &dest, &mut operation.callback())?;
            Ok(dest.clone())
        })?;
        state.update_config(|c| {
            c.vault_mut(&id)?.backup.last = now();
            Ok(())
        })?;
        Ok(made.display().to_string())
    })
    .await
}

/// Where and how often to back up automatically (while the vault is unlocked).
#[tauri::command]
pub fn backup_plan_set(
    picks: State<'_, Picks>,
    state: State<'_, AppState>,
    id: String,
    folder: Option<u32>,
    every_hours: u32,
    keep: u32,
) -> CmdResult<()> {
    let folder = folder.map(|t| picks.path(t)).transpose()?;
    state.update_config(|c| {
        let v = c.vault_mut(&id)?;
        if folder.as_ref().is_some_and(|f| f.starts_with(&v.path)) {
            return Err(CmdError::invalid("keep backups outside the vault folder"));
        }
        let last = v.backup.last;
        v.backup = BackupPlan { dir: folder.clone().or_else(|| v.backup.dir.clone()), every_hours, keep, last };
        Ok(())
    })
}

#[derive(Serialize)]
pub struct Ran {
    vault: String,
    error: Option<String>,
}

/// Runs scheduled backups that are due for unlocked vaults.
#[tauri::command]
pub async fn backup_run_due(app: AppHandle) -> CmdResult<Vec<Ran>> {
    blocking(move || {
        let state = app.state::<AppState>();
        let config = state.config();
        let mut ran = Vec::new();
        for v in config.vaults.iter().filter(|v| state.is_open(&v.id) && v.backup.due(now())) {
            let Some(dir) = v.backup.dir.clone() else { continue };
            // A missing drive is reported, never created.
            let result = if dir.is_dir() {
                state.with(&v.id, |vault| Ok(backup::incremental(vault, &dir, v.backup.keep as usize, &mut |_| true)?)).map(drop)
            } else {
                Err(CmdError::new("io", "the backup folder is not available"))
            };
            if result.is_ok() {
                state.update_config(|c| {
                    c.vault_mut(&v.id)?.backup.last = now();
                    Ok(())
                })?;
            }
            if result.is_err() {
                crate::notify(&app, "An automatic backup could not be made. Open Simple Vault for details.");
            }
            ran.push(Ran { vault: v.name(), error: result.err().map(|e| e.message) });
        }
        Ok(ran)
    })
    .await
}

/// The backups inside a picked `.svbackups` folder.
#[tauri::command]
pub fn backup_list(picks: State<'_, Picks>, token: u32) -> CmdResult<Vec<BackupEntry>> {
    Ok(backup::list(&picks.path(token)?)?)
}

#[derive(Debug, Deserialize)]
pub struct Credential {
    password: Option<Zeroizing<String>>,
    keyfile: Option<u32>,
    recovery: Option<Zeroizing<String>>,
}

fn with_credential<T>(app: &AppHandle, c: &Credential, f: impl FnOnce(SlotKind, &Factors) -> CmdResult<T>) -> CmdResult<T> {
    if let Some(code) = &c.recovery {
        let secret = parse_recovery_code(code)?;
        return f(SlotKind::Recovery, &Factors::secret(&secret));
    }
    let key = keyfile(&app.state::<Picks>(), c.keyfile)?;
    let password = c.password.as_ref().ok_or_else(|| CmdError::invalid("enter the vault password"))?;
    f(SlotKind::Password, &Factors::password(password.as_bytes()).with_keyfile(key.as_ref()))
}

/// What is in a backup, optionally checking every file in it.
#[tauri::command]
pub async fn backup_inspect(app: AppHandle, token: u32, credential: Credential, deep: bool, op: u32) -> CmdResult<Preview> {
    blocking(move || {
        let path = app.state::<Picks>().path(token)?;
        with_credential(&app, &credential, |kind, factors| {
            let mut operation = Operation::start(&app, op, 0);
            Ok(backup::inspect(&path, kind, factors, deep, &mut operation.callback())?)
        })
    })
    .await
}

/// Restores into a new vault folder and adds it to the list.
#[tauri::command]
pub async fn backup_restore(
    app: AppHandle,
    token: u32,
    credential: Credential,
    folder: Option<u32>,
    name: String,
    op: u32,
) -> CmdResult<String> {
    blocking(move || {
        let picks = app.state::<Picks>();
        let source = picks.path(token)?;
        let parent = match folder {
            Some(t) => picks.path(t)?,
            None => app.state::<AppState>().paths.data.clone(),
        };
        let target = parent.join(safe::platform_name(safe::name(name.trim())?));
        with_credential(&app, &credential, |kind, factors| {
            let size = std::fs::metadata(&source).map_or(0, |m| m.len());
            let mut operation = Operation::start(&app, op, size * 2);
            Ok(backup::restore(&source, kind, factors, Path::new(&target), &mut operation.callback())?)
        })?;
        app.state::<AppState>().update_config(|c| Ok(c.add(&target)?))
    })
    .await
}
