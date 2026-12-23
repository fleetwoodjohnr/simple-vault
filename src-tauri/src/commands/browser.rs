//! Settings for the browser extension.

use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager};

use super::vaults::Reauth;
use crate::browser::{self, Folders, Setup, Status};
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
    Ok(browser::register(std::env::consts::OS, &folders, &program, &browser::set_key)?)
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
