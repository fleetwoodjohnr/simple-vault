//! Settings for the browser extension.

use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager};

use super::vaults::Reauth;
use crate::browser::{self, Setup, Status};
use crate::state::AppState;

/// Browsers installed as Snap cannot start programs outside their sandbox, and neither can a
/// Flatpak of this app be started by a browser. (A browser in a Flatpak runs a relay of ours that
/// is placed in its own folders.)
fn available() -> bool {
    cfg!(target_os = "linux") && !std::path::Path::new("/.flatpak-info").exists()
}

fn folders(app: &AppHandle) -> CmdResult<(std::path::PathBuf, std::path::PathBuf)> {
    let find = |r: tauri::Result<std::path::PathBuf>| r.map_err(|e| CmdError::invalid(e.to_string()));
    Ok((find(app.path().config_dir())?, find(app.path().home_dir())?))
}

/// Starts listening and (re)writes the browsers' manifests. Run at startup too, because an
/// AppImage may have been moved since.
pub fn apply(app: &AppHandle) -> CmdResult<Vec<Setup>> {
    let state = app.state::<AppState>();
    if !available() || !state.config().browser.enabled {
        return Ok(Vec::new());
    }
    let (config, home) = folders(app)?;
    #[cfg(target_os = "linux")]
    browser::start(app, &home)?;
    Ok(browser::register(&config, &home, &state.paths.data, &simple_vault_core::paths::program()?)?)
}

#[tauri::command]
pub fn browser_get(app: AppHandle) -> CmdResult<Status> {
    let browser = app.state::<AppState>().config().browser;
    let browsers = apply(&app)?;
    Ok(Status { available: available(), enabled: browser.enabled, browsers, pairings: browser.pairings })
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
            #[cfg(target_os = "linux")]
            browser::stop(&app);
            let (config, home) = folders(&app)?;
            browser::unregister(&config, &home, &state.paths.data);
        }
        Ok(())
    })
    .await
}

#[tauri::command]
pub fn browser_pair_answer(app: AppHandle, allow: bool) {
    #[cfg(target_os = "linux")]
    app.state::<browser::Server>().answer_pairing(allow);
    #[cfg(not(target_os = "linux"))]
    let _ = (app, allow);
}

#[tauri::command]
pub fn browser_unpair(app: AppHandle, token: String) -> CmdResult<()> {
    app.state::<AppState>().update_config(|c| {
        c.browser.pairings.retain(|p| p.token != token);
        Ok(())
    })
}
