//! Paths chosen by the person, held here and referred to by token.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::{CmdError, CmdResult, locked};

#[derive(Default)]
pub struct Picks {
    inner: Mutex<(u32, HashMap<u32, Vec<PathBuf>>)>,
    /// Files this program was asked to open (command line or drag and drop).
    incoming: Mutex<Vec<Picked>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Picked {
    pub token: u32,
    /// File names, for display.
    pub names: Vec<String>,
    /// Full paths, for display only: commands accept the token.
    pub paths: Vec<String>,
    /// Whether the first entry is a folder.
    pub folder: bool,
    /// Sent by another program to be saved in a vault (`--to-vault`), not to be asked about.
    pub to_vault: bool,
}

impl Picks {
    pub fn add(&self, paths: Vec<PathBuf>) -> Picked {
        let mut g = locked(&self.inner);
        g.0 += 1;
        let token = g.0;
        let picked = Picked {
            token,
            names: paths.iter().map(|p| p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into())).collect(),
            paths: paths.iter().map(|p| p.display().to_string()).collect(),
            folder: paths.first().is_some_and(|p| p.is_dir()),
            to_vault: false,
        };
        g.1.insert(token, paths);
        picked
    }

    pub fn paths(&self, token: u32) -> CmdResult<Vec<PathBuf>> {
        locked(&self.inner).1.get(&token).cloned().ok_or_else(|| CmdError::invalid("choose the file again"))
    }

    pub fn path(&self, token: u32) -> CmdResult<PathBuf> {
        self.paths(token)?.into_iter().next().ok_or_else(|| CmdError::invalid("choose the file again"))
    }

    /// Queues files to be offered to the window.
    pub fn push_incoming(&self, paths: Vec<PathBuf>, to_vault: bool) -> bool {
        if paths.is_empty() {
            return false;
        }
        let picked = Picked { to_vault, ..self.add(paths) };
        locked(&self.incoming).push(picked);
        true
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PickKind {
    Files,
    Folder,
    Open,
    Save,
}

fn filter(name: &str) -> Option<(&'static str, &'static [&'static str])> {
    Some(match name {
        "package" => ("Simple Vault packages", &["svpack", "svfile", "001"]),
        "vault" => ("Simple Vault vaults", &["svault"]),
        "backup" => ("Simple Vault backups", &["svbackup", "svbm"]),
        "keyfile" => return None,
        "image" => ("Images", &["png", "jpg", "jpeg"]),
        "import" => ("Password exports", &["csv", "json", "kdbx", "1pux", "zip", "xml"]),
        _ => return None,
    })
}

/// Debug builds can answer dialogs from a file, for end-to-end tests.
#[cfg(debug_assertions)]
fn scripted() -> Option<Option<Vec<PathBuf>>> {
    let file = std::env::var_os("SIMPLE_VAULT_E2E_PICK")?;
    let text = std::fs::read_to_string(&file).unwrap_or_default();
    let mut blocks = text.splitn(2, "\n\n");
    let next: Vec<PathBuf> = blocks.next().unwrap_or("").lines().filter(|l| !l.is_empty()).map(PathBuf::from).collect();
    let _ = std::fs::write(&file, blocks.next().unwrap_or(""));
    Some((!next.is_empty()).then_some(next))
}

/// Shows a native dialog. `None` if the person cancelled.
#[tauri::command]
pub async fn pick(
    app: AppHandle,
    kind: PickKind,
    title: Option<String>,
    kind_filter: Option<String>,
    suggested: Option<String>,
) -> CmdResult<Option<Picked>> {
    crate::blocking(move || {
        #[cfg(debug_assertions)]
        if let Some(answer) = scripted() {
            return Ok(answer.map(|p| app.state::<Picks>().add(p)));
        }
        let mut dialog = app.dialog().file();
        if let Some(window) = app.webview_windows().values().next() {
            dialog = dialog.set_parent(window);
        }
        if let Some(t) = title {
            dialog = dialog.set_title(t);
        }
        if let Some((label, extensions)) = kind_filter.as_deref().and_then(filter) {
            dialog = dialog.add_filter(label, extensions);
            if matches!(kind, PickKind::Open) {
                dialog = dialog.add_filter("All files", &["*"]);
            }
        }
        if let Some(name) = suggested {
            // A name only: never let the window steer the dialog to a directory.
            dialog = dialog.set_file_name(name.replace(['/', '\\'], "-"));
        }
        let chosen = match kind {
            PickKind::Files => dialog.blocking_pick_files(),
            PickKind::Folder => dialog.blocking_pick_folder().map(|p| vec![p]),
            PickKind::Open => dialog.blocking_pick_file().map(|p| vec![p]),
            PickKind::Save => dialog.blocking_save_file().map(|p| vec![p]),
        };
        let paths: Option<Vec<PathBuf>> = chosen.map(|list| list.into_iter().filter_map(|p| p.into_path().ok()).collect());
        Ok(paths.filter(|p| !p.is_empty()).map(|p| app.state::<Picks>().add(p)))
    })
    .await
}

#[tauri::command]
pub fn take_incoming(picks: State<'_, Picks>) -> Vec<Picked> {
    std::mem::take(&mut *locked(&picks.incoming))
}

/// Existing files named on a command line, resolved against `cwd`.
pub fn from_args(args: impl IntoIterator<Item = String>, cwd: &std::path::Path) -> Vec<PathBuf> {
    args.into_iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .map(|a| cwd.join(a.strip_prefix("file://").unwrap_or(&a)))
        .filter(|p| p.exists())
        .collect()
}
