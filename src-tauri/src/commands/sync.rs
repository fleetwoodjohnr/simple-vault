//! Keeping a vault in a WebDAV folder or S3 bucket. The stored password never goes back to the
//! window, and setting where a vault is copied to needs the master password.

use serde::{Deserialize, Serialize};
use simple_vault_core::crypto::Factors;
use simple_vault_core::model::{RemoteConfig, RemoteKind};
use simple_vault_core::sync::{Report, download, sync};
use simple_vault_core::{Zeroizing, now, safe};
use simple_vault_shell::ops::Operation;
use simple_vault_shell::packages::keyfile;
use simple_vault_shell::picks::Picks;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager, State};

use super::vaults::Reauth;
use crate::state::AppState;

#[derive(Serialize)]
pub struct RemoteInfo {
    kind: RemoteKind,
    url: String,
    username: String,
    region: String,
}

#[derive(Deserialize)]
pub struct RemoteInput {
    kind: RemoteKind,
    url: String,
    username: String,
    secret: Zeroizing<String>,
    region: String,
}

impl RemoteInput {
    fn config(&self) -> RemoteConfig {
        RemoteConfig {
            kind: self.kind,
            url: self.url.trim().to_string(),
            username: self.username.trim().to_string(),
            secret: self.secret.to_string(),
            region: self.region.trim().to_string(),
            modified: now(),
        }
    }
}

#[tauri::command]
pub fn sync_get(state: State<'_, AppState>, id: String) -> CmdResult<Option<RemoteInfo>> {
    state.with(&id, |v| {
        let r = &v.catalog.remote;
        Ok((!r.url.is_empty()).then(|| RemoteInfo {
            kind: r.kind,
            url: r.url.clone(),
            username: r.username.clone(),
            region: r.region.clone(),
        }))
    })
}

/// Sets or, with `None`, removes the remote. An empty password keeps the saved one, but only for
/// the same address and user.
#[tauri::command]
pub async fn sync_set(app: AppHandle, id: String, remote: Option<RemoteInput>, auth: Reauth) -> CmdResult<()> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            auth.check(&app, v)?;
            let mut config = remote.as_ref().map_or_else(|| RemoteConfig { modified: now(), ..Default::default() }, RemoteInput::config);
            let old = &v.catalog.remote;
            if config.secret.is_empty() && config.url == old.url && config.username == old.username {
                config.secret.clone_from(&old.secret);
            }
            if !config.url.is_empty() {
                simple_vault_remote::connect(&config)?;
            }
            v.log("security-change", if config.url.is_empty() { "sync turned off" } else { "sync destination changed" });
            v.catalog.remote = config;
            Ok(v.save()?)
        })
    })
    .await
}

// ponytail: the vault is held for the whole transfer, so other actions on it wait. Split the
// download and upload from the merge if slow connections make that a nuisance.
#[tauri::command]
pub async fn sync_now(app: AppHandle, id: String, op: u32) -> CmdResult<Report> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            if v.catalog.remote.url.is_empty() {
                return Err(CmdError::invalid("set up sync first"));
            }
            let mut remote = simple_vault_remote::connect(&v.catalog.remote)?;
            let total = v.catalog.versions().map(|x| x.size).sum();
            let mut operation = Operation::start(&app, op, total);
            Ok(sync(v, &mut *remote, &mut operation.callback())?)
        })
    })
    .await
}

#[derive(Deserialize)]
pub struct Download {
    remote: RemoteInput,
    name: String,
    folder: Option<u32>,
    password: Zeroizing<String>,
    keyfile: Option<u32>,
}

/// Sets up this computer's copy of a synced vault, and leaves it locked.
#[tauri::command]
pub async fn sync_download(app: AppHandle, from: Download, op: u32) -> CmdResult<String> {
    blocking(move || {
        let state = app.state::<AppState>();
        let config = from.remote.config();
        let mut remote = simple_vault_remote::connect(&config)?;
        let key = keyfile(&app.state::<Picks>(), from.keyfile)?;
        let parent = match from.folder {
            Some(token) => app.state::<Picks>().path(token)?,
            None => state.paths.data.clone(),
        };
        let dir = parent.join(safe::platform_name(safe::name(from.name.trim())?));
        let factors = Factors::password(from.password.as_bytes()).with_keyfile(key.as_ref());
        let mut operation = Operation::start(&app, op, 0);
        drop(download(&mut *remote, &dir, &factors, &state.config().device, &mut operation.callback())?);
        state.update_config(|c| Ok(c.add(&dir)?))
    })
    .await
}
