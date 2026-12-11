//! Optional unlock through the system keyring. A random key in the credential store opens a
//! `Device` keyslot; it never stands in for the password where the password is asked for.

use simple_vault_core::Zeroizing;
use simple_vault_core::crypto::{Factors, Key, SlotKind};
use simple_vault_core::vault::{Header, read_header};
use simple_vault_platform::keyring;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager};

use super::vaults::{Reauth, unlock_with};
use crate::state::AppState;

fn account(slot: &[u8; 16]) -> String {
    format!("unlock:{}", slot.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

pub fn device_slots(header: &Header) -> Vec<[u8; 16]> {
    header.slots.iter().filter(|s| s.kind == SlotKind::Device).map(|s| s.id).collect()
}

/// Best effort: the keyslots these opened are already gone or going.
pub fn forget(slots: &[[u8; 16]]) {
    for slot in slots {
        if let Err(e) = keyring::delete(&account(slot)) {
            eprintln!("simple-vault: keyring entry not removed: {e}");
        }
    }
}

#[tauri::command]
pub async fn keyring_available() -> CmdResult<bool> {
    blocking(|| Ok(keyring::available())).await
}

#[tauri::command]
pub async fn vault_enable_keyring(app: AppHandle, id: String, auth: Reauth) -> CmdResult<()> {
    blocking(move || {
        let computer = app.state::<AppState>().config().device.into_bytes();
        app.state::<AppState>().with(&id, |v| {
            auth.check(&app, v)?;
            let secret = Key::random();
            let text = Zeroizing::new(secret.bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
            let slot = v.add_secret_slot(SlotKind::Device, "System keyring", &secret, computer)?;
            if let Err(e) = keyring::set(&account(&slot), &text) {
                v.remove_slot(&slot)?;
                return Err(CmdError::new("keyring", format!("the system keyring did not accept the key: {e}")));
            }
            Ok(())
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_unlock_keyring(app: AppHandle, id: String) -> CmdResult<Vec<String>> {
    blocking(move || {
        let path = app.state::<AppState>().config().vault(&id)?.path.clone();
        for slot in device_slots(&read_header(&path)?) {
            let Some(text) = keyring::get(&account(&slot)).map_err(|e| CmdError::new("keyring", e))? else {
                continue;
            };
            let bytes = Zeroizing::new(
                (0..32).filter_map(|i| text.get(i * 2..i * 2 + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Vec<u8>>(),
            );
            let secret = Key::from_slice(&bytes).map_err(|_| CmdError::new("keyring", "the keyring entry is damaged"))?;
            return unlock_with(&app, &id, SlotKind::Device, &Factors::secret(&secret));
        }
        Err(CmdError::new("keyring", "this computer's keyring holds no key for this vault"))
    })
    .await
}
