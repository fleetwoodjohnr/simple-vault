//! Password health, and the breach check the person explicitly asks for.

use std::collections::BTreeMap;

use simple_vault_core::Uuid;
use simple_vault_core::health::{self, Finding};
use simple_vault_shell::ops::Operation;
use simple_vault_shell::{CmdResult, blocking};
use tauri::{AppHandle, Manager};

use crate::state::AppState;

const RANGE_API: &str = "https://api.pwnedpasswords.com/range/";

#[tauri::command]
pub async fn health_check(app: AppHandle, id: String) -> CmdResult<Vec<Finding>> {
    blocking(move || app.state::<AppState>().with(&id, |v| Ok(health::check(v)))).await
}

#[derive(serde::Serialize)]
pub struct Breached {
    id: Uuid,
    title: String,
    count: u64,
}

/// Sends five characters of each password's hash to haveibeenpwned.com and compares the rest here.
/// The vault is not held locked while waiting for the network.
#[tauri::command]
pub async fn health_breaches(app: AppHandle, id: String, op: u32) -> CmdResult<Vec<Breached>> {
    blocking(move || {
        let hashes = app.state::<AppState>().with(&id, |v| Ok(health::password_hashes(v)))?;
        let mut ranges: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for entry in &hashes {
            ranges.entry(&entry.2[..5]).or_default().push(entry);
        }
        // A request count would be shown as bytes, so no total: the dialog just says it is working.
        let mut operation = Operation::start(&app, op, 0);
        let mut progress = operation.callback();
        let mut out = Vec::new();
        for (prefix, entries) in ranges {
            let response = crate::net::get(&format!("{RANGE_API}{prefix}"), 4 << 20)?;
            let response = String::from_utf8_lossy(&response);
            for (item, title, hash) in entries {
                let count = health::breach_count(&response, &hash[5..]);
                if count > 0 {
                    out.push(Breached { id: *item, title: title.clone(), count });
                }
            }
            if !progress(0) {
                return Err(simple_vault_core::Error::Cancelled.into());
            }
        }
        app.state::<AppState>().with(&id, |v| {
            v.log("breach-check", &format!("{} passwords checked, {} found in breaches", hashes.len(), out.len()));
            Ok(v.save()?)
        })?;
        out.sort_by_key(|b| std::cmp::Reverse(b.count));
        Ok(out)
    })
    .await
}
