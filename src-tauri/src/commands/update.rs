//! Updates are checked, verified and installed here: the window has no updater permission.
//!
//! First the signed release information is checked (see `simple_vault_core::update`); only then
//! does the updater download, verify the file's own signature, and install. Vaults are locked
//! before anything is replaced; update installation never opens or rewrites them.

use std::sync::Mutex;

use serde::Serialize;
use simple_vault_core::update::{self, ReleaseMeta};
use simple_vault_core::{now, update::Offer};
use simple_vault_shell::{CmdError, CmdResult, blocking, locked};
use tauri::utils::config::BundleType;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::state::{AppState, lock};

const RELEASES: &str = "https://github.com/fleetwoodjohnr/simple-vault/releases";

/// The active release key and a spare, so that the active one can be replaced.
const KEYS: [&str; 2] = [include_str!("../../update-keys/active.pub"), include_str!("../../update-keys/spare.pub")];

/// This copy's version. The update rehearsal builds the same source as two different versions.
pub const VERSION: &str = match option_env!("SIMPLE_VAULT_REHEARSAL_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// The update found by the last check.
#[derive(Default)]
pub struct Pending(Mutex<Option<(ReleaseMeta, Update)>>);

#[derive(Serialize)]
pub struct Status {
    current: &'static str,
    version: Option<String>,
    notes: Option<String>,
    stale: bool,
    /// Why this copy cannot install it by itself.
    blocked: Option<String>,
}

/// The update rehearsal builds with its own server and throwaway key. A release build with any of
/// those overrides set does not compile.
#[cfg(not(debug_assertions))]
const _: () = assert!(
    option_env!("SIMPLE_VAULT_UPDATE_BASE").is_none()
        && option_env!("SIMPLE_VAULT_UPDATE_KEY").is_none()
        && option_env!("SIMPLE_VAULT_REHEARSAL_VERSION").is_none(),
    "update rehearsal overrides must not be set in a release build"
);

fn base(channel: &str) -> String {
    match option_env!("SIMPLE_VAULT_UPDATE_BASE") {
        Some(base) => base.to_string(),
        None if channel == "beta" => format!("{RELEASES}/download/channel-beta"),
        None => format!("{RELEASES}/latest/download"),
    }
}

fn keys() -> Vec<&'static str> {
    match option_env!("SIMPLE_VAULT_UPDATE_KEY") {
        Some(key) => vec![key],
        None => KEYS.to_vec(),
    }
}

/// Only installs the updater can replace in place: AppImage, the Windows installers and the
/// macOS app.
fn cannot_install(portable: bool) -> Option<&'static str> {
    if std::env::var_os("FLATPAK_ID").is_some() {
        return Some("Flatpak keeps this app up to date: use your software center.");
    }
    if portable {
        return Some("This is a portable copy. Download the new version from the releases page.");
    }
    match tauri::utils::platform::bundle_type() {
        Some(BundleType::AppImage | BundleType::Nsis | BundleType::Msi | BundleType::App) => None,
        Some(BundleType::Deb | BundleType::Rpm) => Some("Installed as a system package: update it with your package manager."),
        _ => Some("This copy was not installed with a Simple Vault installer. Download the new version from the releases page."),
    }
}

fn failed(what: &'static str) -> impl Fn(tauri_plugin_updater::Error) -> CmdError {
    move |e| CmdError::new("update", format!("{what} ({e})"))
}

/// Asks for new releases. With `automatic`, only if the setting allows it and the interval passed.
#[tauri::command]
pub async fn update_check(app: AppHandle, automatic: bool) -> CmdResult<Option<Status>> {
    let state = app.state::<AppState>();
    let config = state.config();
    let prefs = &config.prefs;
    if automatic && (!prefs.update_check || now() - config.update_last_check < i64::from(prefs.update_interval_hours.max(1)) * 3_600_000) {
        return Ok(None);
    }
    let channel = prefs.update_channel.clone();
    let seen = config.update_seen.get(&channel).copied().unwrap_or(0);
    let base = base(&channel);
    let fetched = {
        let base = base.clone();
        let channel = channel.clone();
        blocking(move || {
            let meta = crate::net::get(&format!("{base}/release-meta.json"), 64 << 10)?;
            let signature = crate::net::get(&format!("{base}/release-meta.json.sig"), 4 << 10)?;
            let (meta, signer) = update::verify(&meta, &String::from_utf8_lossy(&signature), &keys())?;
            let offer = update::evaluate(&meta, VERSION, &channel, seen, now() / 1000)?;
            Ok((meta, signer, offer))
        })
        .await?
    };
    let (meta, signer, Offer { version, stale, blocked }) = fetched;
    state.update_config(|c| {
        c.update_last_check = now();
        c.update_seen.insert(channel.clone(), meta.issued);
        Ok(())
    })?;

    let mut status = Status { current: VERSION, version, notes: None, stale, blocked: blocked.map(Into::into) };
    *locked(&app.state::<Pending>().0) = None;
    if status.version.is_some() && status.blocked.is_none() {
        status.blocked = cannot_install(state.paths.portable).map(Into::into);
    }
    if status.version.is_some() && status.blocked.is_none() {
        let offline = "Couldn't read the update feed";
        let endpoint = format!("{base}/latest.json").parse().map_err(|_| CmdError::invalid("bad update address"))?;
        let found = app
            .updater_builder()
            .pubkey(keys()[signer].trim())
            .endpoints(vec![endpoint])
            .map_err(failed(offline))?
            .build()
            .map_err(failed(offline))?
            .check()
            .await
            .map_err(failed(offline))?;
        match found {
            // The feed must announce exactly what the signed information names.
            Some(found) if found.version == meta.version => {
                status.notes = found.body.clone();
                *locked(&app.state::<Pending>().0) = Some((meta, found));
            }
            _ => status.blocked = Some("The update feed does not match the signed release information. Try again later.".into()),
        }
    }
    Ok(Some(status))
}

#[tauri::command]
pub async fn update_install(app: AppHandle, op: u32) -> CmdResult<()> {
    if let Some(why) = cannot_install(app.state::<AppState>().paths.portable) {
        return Err(CmdError::invalid(why));
    }
    let (meta, found) = locked(&app.state::<Pending>().0).clone().ok_or_else(|| CmdError::invalid("check for updates first"))?;
    let progress = app.clone();
    let mut done = 0u64;
    // Nothing is returned unless the download's own signature checks out.
    let bytes = found
        .download(
            move |chunk, total| {
                done += chunk as u64;
                let _ = progress.emit("progress", serde_json::json!({ "op": op, "done": done, "total": total.unwrap_or(0) }));
            },
            || {},
        )
        .await
        .map_err(failed("The update could not be downloaded or is not signed by Simple Vault. Nothing was changed"))?;
    let name = found.download_url.path_segments().and_then(Iterator::last).unwrap_or_default().to_string();
    update::check_artifact(&meta, &name, &bytes)?;
    let handle = app.clone();
    blocking(move || {
        // Locking waits for running operations and drops every key before files are replaced.
        lock(&handle, None, "update");
        found.install(bytes).map_err(failed("The update could not be installed. Nothing was changed"))
    })
    .await?;
    app.restart()
}
