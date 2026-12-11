//! Importing from other password managers, and exporting. Previews carry no secret values.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use simple_vault_core::import::{self, Column, Duplicates, Match, Target};
use simple_vault_core::model::ItemKind;
use simple_vault_core::package::{self, Compression, Kind};
use simple_vault_core::paths::write_private;
use simple_vault_core::{Uuid, Zeroizing, export};
use simple_vault_shell::picks::Picks;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager};

use super::vaults::{Reauth, Strength};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct Source {
    file: u32,
    password: Option<Zeroizing<String>>,
    keyfile: Option<u32>,
    mapping: Option<Vec<Target>>,
}

fn read(app: &AppHandle, source: &Source) -> CmdResult<import::Parsed> {
    let picks = app.state::<Picks>();
    let bounded = |path: PathBuf| -> CmdResult<Zeroizing<Vec<u8>>> {
        if fs::metadata(&path)?.len() > import::MAX_FILE {
            return Err(CmdError::invalid("that file is too large to import"));
        }
        Ok(Zeroizing::new(fs::read(path)?))
    };
    let bytes = bounded(picks.path(source.file)?)?;
    let keyfile = source.keyfile.map(|t| bounded(picks.path(t)?)).transpose()?;
    let options = import::Options {
        password: source.password.as_ref().map(|p| p.as_str()),
        keyfile: keyfile.as_ref().map(|k| k.as_slice()),
        mapping: source.mapping.as_deref(),
    };
    Ok(import::parse(&bytes, &options)?)
}

#[derive(Serialize)]
pub struct Row {
    title: String,
    username: String,
    kind: ItemKind,
    matched: Match,
    attachments: usize,
}

#[derive(Serialize)]
pub struct Preview {
    format: &'static str,
    columns: Vec<Column>,
    rows: Vec<Row>,
    warnings: Vec<String>,
}

#[tauri::command]
pub async fn import_preview(app: AppHandle, id: String, source: Source) -> CmdResult<Preview> {
    blocking(move || {
        let parsed = read(&app, &source)?;
        app.state::<AppState>().with(&id, |v| {
            let rows = parsed
                .drafts
                .iter()
                .zip(import::matches(v, &parsed.drafts))
                .map(|(d, (matched, _))| Row {
                    title: d.item.title.clone(),
                    username: d.item.username().to_string(),
                    kind: d.item.kind,
                    matched,
                    attachments: d.files.len(),
                })
                .collect();
            Ok(Preview { format: parsed.format, columns: parsed.columns, rows, warnings: parsed.warnings })
        })
    })
    .await
}

#[tauri::command]
pub async fn import_apply(
    app: AppHandle,
    id: String,
    source: Source,
    duplicates: Duplicates,
    leave_out: HashSet<usize>,
) -> CmdResult<import::Report> {
    blocking(move || {
        let parsed = read(&app, &source)?;
        app.state::<AppState>().with(&id, |v| Ok(import::apply(v, parsed, duplicates, &leave_out)?))
    })
    .await
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Package,
    Kdbx,
    Json,
    Csv,
}

#[derive(Deserialize)]
pub struct Export {
    /// Every record outside the trash when absent.
    items: Option<Vec<Uuid>>,
    format: Format,
    dest: u32,
    /// For the encrypted formats.
    #[serde(default)]
    password: Zeroizing<String>,
    strength: Strength,
}

/// Always asks for the master password: an export takes secrets out of the vault.
#[tauri::command]
pub async fn export_records(app: AppHandle, id: String, export: Export, auth: Reauth) -> CmdResult<String> {
    blocking(move || {
        let mut path = app.state::<Picks>().path(export.dest)?;
        let extension = match export.format {
            Format::Package => "svfile",
            Format::Kdbx => "kdbx",
            Format::Json => "json",
            Format::Csv => "csv",
        };
        if path.extension().is_none_or(|e| e != extension) {
            let mut name = path.into_os_string();
            name.push(format!(".{extension}"));
            path = name.into();
        }
        app.state::<AppState>().with(&id, |v| {
            auth.check(&app, v)?;
            let items = export.items.as_deref();
            match export.format {
                Format::Package => {
                    if export.password.chars().count() < 8 {
                        return Err(CmdError::invalid("use at least 8 characters for the export password"));
                    }
                    let (cipher, kdf) = export.strength.get()?;
                    let options = package::Options {
                        password: export.password.as_bytes(),
                        keyfile: None,
                        cipher,
                        kdf,
                        compression: Compression::default(),
                        kind: Kind::File,
                        volume_size: None,
                    };
                    export::package(v, items, &path, &options)?;
                }
                Format::Kdbx => write_private(&path, &export::kdbx(v, items, &export.password)?)?,
                Format::Json => write_private(&path, &export::json(v, items)?)?,
                Format::Csv => write_private(&path, &export::csv(v, items)?)?,
            }
            v.log("records-exported", &format!("as {extension}"));
            v.save()?;
            Ok(path.display().to_string())
        })
    })
    .await
}
