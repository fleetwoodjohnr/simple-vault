//! Settings for the browser extension.

use std::time::Duration;

use simple_vault_core::items::{self, FieldInput, ItemInput};
use simple_vault_core::model::{FieldKind, Item, ItemKind};
use simple_vault_core::vault::Vault;
use simple_vault_core::{Zeroizing, paths};

use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager};

use super::vaults::Reauth;
use crate::browser::{self, Folders, Setup, Status};
use crate::sign;
use crate::state::AppState;

/// A Flatpak of this app cannot be started by a browser, nor can a Chromium installed as Snap
/// start it. (A browser in a Flatpak runs a relay of ours that is placed in its own folders.)
fn available() -> bool {
    !std::path::Path::new("/.flatpak-info").exists()
}

fn folders(app: &AppHandle) -> CmdResult<Folders> {
    let find = |r: tauri::Result<std::path::PathBuf>| r.map_err(|e| CmdError::invalid(e.to_string()));
    Ok(Folders {
        config: find(app.path().config_dir())?,
        local: find(app.path().local_data_dir())?,
        home: find(app.path().home_dir())?,
        data: app.state::<AppState>().paths.data.clone(),
    })
}

/// Starts listening and (re)writes the browsers' manifests. Run at startup too, because an
/// AppImage may have been moved since.
pub fn apply(app: &AppHandle) -> CmdResult<Vec<Setup>> {
    let state = app.state::<AppState>();
    if !available() || !state.config().browser.enabled {
        return Ok(Vec::new());
    }
    let folders = folders(app)?;
    browser::start(app, &folders.home)?;
    let program = simple_vault_core::paths::program()?;
    let own = state.config().browser.firefox_id;
    Ok(browser::register(std::env::consts::OS, &folders, &program, own.as_deref(), &browser::set_key)?)
}

#[tauri::command]
pub async fn browser_get(app: AppHandle) -> CmdResult<Status> {
    // Off the main thread: on Windows, writing the registry starts a program for each key.
    blocking(move || {
        let browser = app.state::<AppState>().config().browser;
        let browsers = apply(&app)?;
        let os = std::env::consts::OS;
        Ok(Status { os, available: available(), enabled: browser.enabled, browsers, pairings: browser.pairings })
    })
    .await
}

/// Turning it on needs the master password of an open vault. Turning it off forgets every
/// connected browser.
#[tauri::command]
pub async fn browser_set(app: AppHandle, enabled: bool, id: Option<String>, auth: Option<Reauth>) -> CmdResult<()> {
    blocking(move || {
        let state = app.state::<AppState>();
        if enabled {
            if !available() {
                return Err(CmdError::invalid("browser integration is not available here"));
            }
            let (id, auth) = id.zip(auth).ok_or_else(|| CmdError::new("reauth", "unlock a vault and confirm its password"))?;
            state.with(&id, |v| auth.check(&app, v).map(drop))?;
        }
        state.update_config(|c| {
            c.browser.enabled = enabled;
            if !enabled {
                c.browser.pairings.clear();
            }
            Ok(())
        })?;
        if enabled {
            apply(&app)?;
        } else {
            browser::stop(&app);
            browser::unregister(std::env::consts::OS, &folders(&app)?, &browser::delete_key);
        }
        Ok(())
    })
    .await
}

#[tauri::command]
pub fn browser_pair_answer(app: AppHandle, allow: bool) {
    app.state::<browser::Server>().answer_pairing(allow);
}

#[tauri::command]
pub fn browser_unpair(app: AppHandle, token: String) -> CmdResult<()> {
    app.state::<AppState>().update_config(|c| {
        c.browser.pairings.retain(|p| p.token != token);
        Ok(())
    })
}

/// The record a person's Mozilla key is kept in, inside their vault like any other.
const KEY_TITLE: &str = "Mozilla add-on signing key";
const KEY_PAGE: &str = "https://addons.mozilla.org/developers/addon/api/key/";

fn key_record(vault: &Vault) -> Option<&Item> {
    vault.catalog.items.values().find(|i| i.kind == ItemKind::ApiKey && i.title == KEY_TITLE && i.meta.trashed.is_none())
}

/// Saves the key, over an earlier one if there is one.
fn keep_key(vault: &mut Vault, issuer: &str, secret: Zeroizing<String>) -> CmdResult<()> {
    let id = key_record(vault).map(|i| i.meta.id);
    let field =
        |name: &str, kind, value: &str| FieldInput { name: name.into(), kind, value: Some(Zeroizing::new(value.into())), previous: None };
    let fields = vec![
        field("Service", FieldKind::Text, "addons.mozilla.org"),
        field("Key ID", FieldKind::Text, issuer),
        field("API secret", FieldKind::Secret, &secret),
        field("Website", FieldKind::Url, KEY_PAGE),
    ];
    items::save(vault, ItemInput { id, kind: ItemKind::ApiKey, title: KEY_TITLE.into(), fields, ..Default::default() })?;
    Ok(())
}

fn kept_key(vault: &Vault) -> Option<sign::Key> {
    let item = key_record(vault)?;
    let value = |name: &str| item.field(name).map(|f| f.value.clone()).filter(|v| !v.is_empty());
    Some(sign::Key { issuer: value("Key ID")?.to_string(), secret: value("API secret")? })
}

/// Whose key this vault holds, if any. Never the secret.
#[tauri::command]
pub fn firefox_key(app: AppHandle, id: String) -> CmdResult<Option<String>> {
    app.state::<AppState>().with(&id, |v| Ok(kept_key(v).map(|k| k.issuer)))
}

/// Has Mozilla sign this person's own copy of the extension and returns where the file is. A key
/// given here is kept in the vault first.
#[tauri::command]
pub async fn firefox_sign(app: AppHandle, id: String, issuer: Option<String>, secret: Option<Zeroizing<String>>) -> CmdResult<String> {
    blocking(move || {
        let state = app.state::<AppState>();
        if !available() || !state.config().browser.enabled {
            return Err(CmdError::invalid("turn on browser integration first"));
        }
        // The vault is not held while Mozilla works, which can take minutes.
        let key = state.with(&id, |v| {
            if let Some((issuer, secret)) = issuer.zip(secret) {
                let (issuer, secret) = (issuer.trim(), Zeroizing::new(secret.trim().to_string()));
                if !issuer.starts_with("user:") || secret.is_empty() {
                    return Err(CmdError::invalid("the issuer starts with “user:”, and the secret is needed too"));
                }
                keep_key(v, issuer, secret)?;
            }
            kept_key(v).ok_or_else(|| CmdError::invalid("enter your Mozilla key first"))
        })?;
        let own = sign::extension_id(&key.issuer);
        let version = env!("CARGO_PKG_VERSION");
        let package = sign::package(&browser::EXTENSION, &own)?;
        let (patience, pause) = (Duration::from_secs(600), Duration::from_secs(5));
        let signed = sign::sign(sign::AMO, &key, &own, version, &package, patience, pause)?;

        let folder = app.path().download_dir().unwrap_or_else(|_| state.paths.data.clone());
        std::fs::create_dir_all(&folder)?;
        let file = folder.join(format!("simple-vault-firefox-{version}.xpi"));
        paths::write_private(&file, &signed)?;
        state.update_config(|c| {
            c.browser.firefox_id = Some(own.clone());
            Ok(())
        })?;
        // So that Firefox may start the program for this ID.
        apply(&app)?;
        let _ = state.with(&id, |v| {
            v.log("browser", "the Firefox extension was signed");
            Ok(())
        });
        Ok(file.display().to_string())
    })
    .await
}
