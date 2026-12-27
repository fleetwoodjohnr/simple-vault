//! Password-manager records, the generator, one-time codes and the clipboard.

use std::time::Duration;

use serde::Serialize;
use simple_vault_core::generate::{Generated, Recipe, Strength, generate, strength};
use simple_vault_core::items::{self, BulkEdit, Detail, ItemInput, Summary};
use simple_vault_core::model::{FieldKind, Meta, Template};
use simple_vault_core::otp::{Moving, Otp, advance_counter, read_qr};
use simple_vault_core::{Uuid, Zeroizing, files, now};
use simple_vault_shell::ops::Operation;
use simple_vault_shell::picks::Picks;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_opener::OpenerExt;

use super::vaults::Reauth;
use crate::state::AppState;

#[tauri::command]
pub fn items_list(state: State<'_, AppState>, id: String) -> CmdResult<Vec<Summary>> {
    state.with(&id, |v| Ok(items::list(v)))
}

#[tauri::command]
pub fn item_detail(state: State<'_, AppState>, id: String, item: Uuid) -> CmdResult<Detail> {
    state.touch(&id);
    state.with(&id, |v| Ok(items::detail(v, &item)?))
}

/// Applies the vault's "ask again" setting, before anything that shows, copies or hands out a secret
/// or the contents of a file.
pub(super) fn gate(app: &AppHandle, vault: &simple_vault_core::vault::Vault, auth: Option<&Reauth>) -> CmdResult<()> {
    if vault.catalog.settings.reauth_reveal {
        auth.ok_or_else(|| CmdError::new("reauth", "confirm your master password"))?.check(app, vault)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn item_reveal(app: AppHandle, id: String, item: Uuid, field: usize, auth: Option<Reauth>) -> CmdResult<Zeroizing<String>> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            gate(&app, v, auth.as_ref())?;
            Ok(items::reveal(v, &item, field)?)
        })
    })
    .await
}

#[tauri::command]
pub async fn item_reveal_history(
    app: AppHandle,
    id: String,
    item: Uuid,
    index: usize,
    auth: Option<Reauth>,
) -> CmdResult<Zeroizing<String>> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            gate(&app, v, auth.as_ref())?;
            Ok(items::reveal_history(v, &item, index)?)
        })
    })
    .await
}

fn copy(app: &AppHandle, text: Zeroizing<String>) -> CmdResult<u32> {
    let state = app.state::<AppState>();
    let ticket = state.clipboard.copy_secret(text).map_err(|e| CmdError::new("clipboard", e))?;
    let seconds = state.config().prefs.clipboard_seconds;
    if seconds > 0 {
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(u64::from(seconds)));
            app.state::<AppState>().clipboard.clear(Some(ticket));
        });
    }
    Ok(seconds)
}

/// Copies a field without showing it. A one-time-code field copies the current code. Returns the
/// seconds until the clipboard is cleared (0 = not cleared).
#[tauri::command]
pub async fn item_copy(app: AppHandle, id: String, item: Uuid, field: usize, auth: Option<Reauth>) -> CmdResult<u32> {
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch(&id);
        let text = state.with(&id, |v| {
            let (kind, value) = {
                let record = items::get(v, &item)?;
                let f = record.fields.get(field).ok_or_else(|| CmdError::invalid("no such field"))?;
                (f.kind, f.value.clone())
            };
            if kind.is_secret() {
                gate(&app, v, auth.as_ref())?;
            }
            if kind == FieldKind::Totp {
                return Ok(Zeroizing::new(Otp::parse(&value)?.code(now() as u64 / 1000)?.0));
            }
            Ok(value)
        })?;
        copy(&app, text)
    })
    .await
}

#[derive(serde::Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Main {
    Password,
    Username,
}

/// Copies a record's account password or username without showing it (the list's Ctrl+C).
#[tauri::command]
pub async fn item_copy_main(app: AppHandle, id: String, item: Uuid, which: Main, auth: Option<Reauth>) -> CmdResult<u32> {
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch(&id);
        let text = state.with(&id, |v| {
            let record = items::get(v, &item)?;
            let text = match which {
                Main::Password => {
                    let p = record.password().ok_or_else(|| CmdError::invalid("This record has no password"))?;
                    Zeroizing::new(p.to_string())
                }
                Main::Username => {
                    let u = record.username();
                    if u.is_empty() {
                        return Err(CmdError::invalid("This record has no username"));
                    }
                    Zeroizing::new(u.to_string())
                }
            };
            if matches!(which, Main::Password) {
                gate(&app, v, auth.as_ref())?;
            }
            Ok(text)
        })?;
        copy(&app, text)
    })
    .await
}

/// Copies text the window already holds (a generated password, a recovery key).
#[tauri::command]
pub fn copy_text(app: AppHandle, text: String) -> CmdResult<u32> {
    if text.len() > 1 << 20 {
        return Err(CmdError::invalid("that is too much text to copy"));
    }
    copy(&app, Zeroizing::new(text))
}

#[tauri::command]
pub async fn item_save(app: AppHandle, id: String, input: ItemInput) -> CmdResult<Uuid> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(items::save(v, input)?))).await
}

#[tauri::command]
pub async fn item_bulk(app: AppHandle, id: String, ids: Vec<Uuid>, edit: BulkEdit) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(items::bulk_edit(v, &ids, &edit)?))).await
}

#[tauri::command]
pub async fn item_duplicate(app: AppHandle, id: String, item: Uuid) -> CmdResult<Uuid> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(items::duplicate(v, &item)?))).await
}

#[tauri::command]
pub async fn item_trash(app: AppHandle, id: String, ids: Vec<Uuid>, trashed: bool) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(items::set_trashed(v, &ids, trashed)?))).await
}

#[tauri::command]
pub async fn item_purge(app: AppHandle, id: String, ids: Vec<Uuid>) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(items::purge(v, &ids)?))).await
}

/// Copies or moves records and files to another unlocked vault.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn transfer(
    app: AppHandle,
    from: String,
    to: String,
    item_ids: Vec<Uuid>,
    node_ids: Vec<Uuid>,
    remove: bool,
    op: u32,
    auth: Option<Reauth>,
) -> CmdResult<()> {
    blocking(move || {
        app.state::<AppState>().with_two(&from, &to, |a, b| {
            // The other vault may show them without asking.
            gate(&app, a, auth.as_ref())?;
            let mut operation = Operation::start(&app, op, 0);
            for id in &item_ids {
                items::copy_to(a, id, b, &mut operation.callback())?;
            }
            if !node_ids.is_empty() {
                files::copy_to(a, &node_ids, b, None, &mut operation.callback())?;
            }
            if remove {
                // Only after everything arrived; originals go to the trash, not deleted.
                if !item_ids.is_empty() {
                    items::set_trashed(a, &item_ids, true)?;
                }
                if !node_ids.is_empty() {
                    files::set_trashed(a, &node_ids, true)?;
                }
            }
            Ok(())
        })
    })
    .await
}

#[derive(Serialize)]
pub struct Hit {
    vault: String,
    items: Vec<Uuid>,
    files: Vec<Uuid>,
}

/// Searches every unlocked vault. Locked vaults are never touched.
#[tauri::command]
pub fn search(state: State<'_, AppState>, query: String) -> Vec<Hit> {
    state
        .open_ids()
        .into_iter()
        .filter_map(|id| {
            state.with(&id, |v| Ok(Hit { vault: id.clone(), items: items::search(v, &query), files: files::search(v, &query) })).ok()
        })
        .collect()
}

#[derive(Serialize)]
pub struct Code {
    code: String,
    remaining: Option<u64>,
    period: Option<u64>,
}

#[tauri::command]
pub async fn item_otp(app: AppHandle, id: String, item: Uuid, field: usize, auth: Option<Reauth>) -> CmdResult<Code> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            gate(&app, v, auth.as_ref())?;
            let otp = Otp::parse(&items::reveal(v, &item, field)?)?;
            let (code, remaining) = otp.code(now() as u64 / 1000)?;
            let period = match otp.moving {
                Moving::Time { period } => Some(period),
                Moving::Counter(_) => None,
            };
            Ok(Code { code, remaining, period })
        })
    })
    .await
}

/// Moves a counter-based code to its next value.
#[tauri::command]
pub async fn item_otp_next(app: AppHandle, id: String, item: Uuid, field: usize) -> CmdResult<()> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            let next = advance_counter(&items::reveal(v, &item, field)?)?;
            let record = v.catalog.items.get_mut(&item).ok_or_else(|| CmdError::invalid("no such record"))?;
            record.fields[field].value = next;
            record.meta.touch();
            Ok(v.save()?)
        })
    })
    .await
}

/// Reads an `otpauth://` link from a picked QR image.
#[tauri::command]
pub async fn qr_read(app: AppHandle, token: u32) -> CmdResult<Zeroizing<String>> {
    blocking(move || {
        let path = app.state::<Picks>().path(token)?;
        if std::fs::metadata(&path)?.len() > 20 << 20 {
            return Err(CmdError::invalid("that image is too large"));
        }
        let text = read_qr(&std::fs::read(path)?)?;
        Otp::parse(&text)?;
        Ok(text)
    })
    .await
}

#[tauri::command]
pub fn password_generate(recipe: Recipe, count: Option<usize>) -> CmdResult<Vec<Generated>> {
    (0..count.unwrap_or(1).clamp(1, 100)).map(|_| Ok(generate(&recipe)?)).collect()
}

#[tauri::command]
pub async fn password_strength(password: String) -> CmdResult<Strength> {
    let password = Zeroizing::new(password);
    blocking(move || Ok(strength(&password, &[]))).await
}

#[tauri::command]
pub async fn item_attach(app: AppHandle, id: String, item: Uuid, token: u32, op: u32) -> CmdResult<()> {
    blocking(move || {
        let paths = app.state::<Picks>().paths(token)?;
        app.state::<AppState>().with(&id, |v| {
            let mut operation = Operation::start(&app, op, simple_vault_shell::ops::disk_size(&paths));
            for path in &paths {
                let name = path.file_name().map_or_else(|| "attachment".into(), |n| n.to_string_lossy().into_owned());
                if !path.is_file() {
                    return Err(CmdError::invalid("attach files, not folders"));
                }
                items::attach(v, &item, &name, std::fs::File::open(path)?, &mut operation.callback())?;
            }
            Ok(())
        })
    })
    .await
}

#[tauri::command]
pub async fn attachment_export(app: AppHandle, id: String, item: Uuid, attachment: Uuid, dest: u32, auth: Option<Reauth>) -> CmdResult<()> {
    blocking(move || {
        let path = app.state::<Picks>().path(dest)?;
        app.state::<AppState>().with(&id, |v| {
            gate(&app, v, auth.as_ref())?;
            let mut out = simple_vault_core::paths::AtomicFile::new(&path)?;
            items::read_attachment(v, &item, &attachment, out.file(), &mut |_| true)?;
            out.commit()?;
            v.log("files-exported", "1 attachment");
            Ok(v.save()?)
        })
    })
    .await
}

#[tauri::command]
pub async fn item_detach(app: AppHandle, id: String, item: Uuid, attachment: Uuid) -> CmdResult<()> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(items::detach(v, &item, &attachment)?))).await
}

#[tauri::command]
pub fn templates_list(state: State<'_, AppState>, id: String) -> CmdResult<Vec<Template>> {
    state.with(&id, |v| Ok(v.catalog.templates.values().cloned().collect()))
}

#[tauri::command]
pub async fn template_save(app: AppHandle, id: String, name: String, category: String, fields: Vec<(String, FieldKind)>) -> CmdResult<()> {
    blocking(move || {
        if name.trim().is_empty() || name.len() > 100 || fields.len() > 100 {
            return Err(CmdError::invalid("give the template a name"));
        }
        app.state::<AppState>().with(&id, |v| {
            let template = Template { meta: Meta::new(), name: name.trim().into(), category, fields };
            v.catalog.templates.insert(template.meta.id, template);
            Ok(v.save()?)
        })
    })
    .await
}

#[tauri::command]
pub async fn template_delete(app: AppHandle, id: String, template: Uuid) -> CmdResult<()> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            v.catalog.templates.remove(&template);
            v.catalog.tombstones.insert(template, now());
            Ok(v.save()?)
        })
    })
    .await
}

/// Opens a record's website in the browser. Only http and https links are ever opened.
#[tauri::command]
pub fn open_website(app: AppHandle, state: State<'_, AppState>, id: String, item: Uuid) -> CmdResult<()> {
    let address = state.with(&id, |v| Ok(items::get(v, &item)?.url().trim().to_string()))?;
    let text = if address.contains("://") { address } else { format!("https://{address}") };
    let url = url::Url::parse(&text).map_err(|_| CmdError::invalid("that is not a web address"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(CmdError::invalid("only web addresses can be opened"));
    }
    app.opener().open_url(url.as_str(), None::<&str>).map_err(|e| CmdError::new("io", e.to_string()))
}
