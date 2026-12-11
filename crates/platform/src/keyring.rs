//! The system credential store: Secret Service on Linux, Credential Manager on Windows, Keychain
//! on macOS. Anything running as the signed-in user can ask it for these entries.

use keyring_core::{Entry, Error};
use zeroize::Zeroizing;

const SERVICE: &str = "dev.simplevault.desktop";

fn connect() -> Result<(), String> {
    if keyring_core::get_default_store().is_some() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let store = zbus_secret_service_keyring_store::Store::new();
    #[cfg(target_os = "windows")]
    let store = windows_native_keyring_store::Store::new();
    #[cfg(target_os = "macos")]
    let store = apple_native_keyring_store::keychain::Store::new();
    keyring_core::set_default_store(store.map_err(|e| e.to_string())?);
    Ok(())
}

fn entry(id: &str) -> Result<Entry, String> {
    connect()?;
    // Keep Windows credentials on this computer instead of letting them roam.
    #[cfg(target_os = "windows")]
    let entry = Entry::new_with_modifiers(SERVICE, id, &std::collections::HashMap::from([("persistence", "Local")]));
    #[cfg(not(target_os = "windows"))]
    let entry = Entry::new(SERVICE, id);
    entry.map_err(|e| e.to_string())
}

/// Whether a credential store answers (Secret Service may be installed but not running).
pub fn available() -> bool {
    get("probe").is_ok()
}

pub fn get(id: &str) -> Result<Option<Zeroizing<String>>, String> {
    match entry(id)?.get_password() {
        Ok(secret) => Ok(Some(Zeroizing::new(secret))),
        Err(Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub fn set(id: &str, secret: &str) -> Result<(), String> {
    entry(id)?.set_password(secret).map_err(|e| e.to_string())
}

pub fn delete(id: &str) -> Result<(), String> {
    match entry(id)?.delete_credential() {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
