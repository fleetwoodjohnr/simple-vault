//! Unlock with a security key (Linux only: Windows reserves these devices for its own interface,
//! and macOS has not been looked at) or with Windows Hello. Neither has been used with real
//! hardware.

use simple_vault_core::Zeroizing;
use simple_vault_core::crypto::{Factors, SlotKind};
use simple_vault_core::fido;
use simple_vault_core::vault::read_header;
use simple_vault_shell::{CmdError, CmdResult, blocking};
use tauri::{AppHandle, Manager};

use super::vaults::{Reauth, unlock_with};
use crate::state::AppState;

#[cfg(target_os = "linux")]
mod usb {
    use ctap_hid_fido2::fidokey::{AssertionExtension, CredentialExtension, GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
    use ctap_hid_fido2::{Cfg, FidoKeyHid, FidoKeyHidFactory, verifier};
    use simple_vault_core::fido::SecurityKey;
    use simple_vault_core::{Error, Result, Zeroizing};

    /// The relying party the credentials are made for.
    const RELYING_PARTY: &str = "simplevault.local";

    pub struct Usb;

    fn device() -> Result<FidoKeyHid> {
        // The library's log would print what passes between here and the key.
        let mut config = Cfg::init();
        config.enable_log = false;
        FidoKeyHidFactory::create(&config).map_err(|e| Error::invalid(format!("plug in one security key ({e})")))
    }

    fn failed(e: impl std::fmt::Display) -> Error {
        Error::invalid(format!("the security key did not do it: {e}"))
    }

    impl SecurityKey for Usb {
        fn register(&mut self, pin: &str) -> Result<Vec<u8>> {
            let challenge = verifier::create_challenge();
            let args = MakeCredentialArgsBuilder::new(RELYING_PARTY, &challenge)
                .pin(pin)
                .extensions(&[CredentialExtension::HmacSecret(Some(true))])
                .build();
            let made = device()?.make_credential_with_args(&args).map_err(failed)?;
            let checked = verifier::verify_attestation(RELYING_PARTY, &challenge, &made);
            if !checked.is_success {
                return Err(failed("its answer could not be verified"));
            }
            Ok(checked.credential_id)
        }

        fn secret(&mut self, credential: &[u8], salt: &[u8; 32], pin: &str) -> Result<Zeroizing<[u8; 32]>> {
            let challenge = verifier::create_challenge();
            let args = GetAssertionArgsBuilder::new(RELYING_PARTY, &challenge)
                .pin(pin)
                .credential_id(credential)
                .extensions(&[AssertionExtension::HmacSecret(Some(*salt))])
                .build();
            let answers = device()?.get_assertion_with_args(&args).map_err(failed)?;
            answers
                .iter()
                .flat_map(|a| &a.extensions)
                .find_map(|e| match e {
                    AssertionExtension::HmacSecret(Some(secret)) => Some(Zeroizing::new(*secret)),
                    _ => None,
                })
                .ok_or_else(|| failed("it does not support hmac-secret"))
        }
    }
}

#[cfg(windows)]
mod hello {
    use simple_vault_core::fido::{SecurityKey, secret_from_signature};
    use simple_vault_core::{Error, Result, Uuid, Zeroizing};
    use simple_vault_platform::hello;

    pub struct Hello;

    impl SecurityKey for Hello {
        fn register(&mut self, _: &str) -> Result<Vec<u8>> {
            let name = format!("simple-vault-{}", Uuid::new_v4().simple());
            hello::create(&name).map_err(Error::invalid)?;
            Ok(name.into_bytes())
        }

        fn secret(&mut self, credential: &[u8], salt: &[u8; 32], _: &str) -> Result<Zeroizing<[u8; 32]>> {
            let name = std::str::from_utf8(credential).map_err(|_| Error::invalid("the Windows Hello entry is damaged"))?;
            Ok(secret_from_signature(&hello::sign(name, salt).map_err(Error::invalid)?))
        }
    }
}

#[cfg(windows)]
fn hello_key() -> CmdResult<Box<dyn fido::SecurityKey>> {
    Ok(Box::new(hello::Hello))
}

#[cfg(not(windows))]
fn hello_key() -> CmdResult<Box<dyn fido::SecurityKey>> {
    Err(CmdError::invalid("Windows Hello is only on Windows"))
}

#[cfg(windows)]
use simple_vault_platform::hello::available as hello_supported;

#[cfg(not(windows))]
fn hello_supported() -> bool {
    false
}

#[tauri::command]
pub async fn hello_available() -> CmdResult<bool> {
    blocking(|| Ok(hello_supported())).await
}

#[tauri::command]
pub async fn vault_enable_hello(app: AppHandle, id: String, auth: Reauth) -> CmdResult<()> {
    blocking(move || {
        let mut key = hello_key()?;
        app.state::<AppState>().with(&id, |v| {
            auth.check(&app, v)?;
            Ok(fido::add(v, &mut *key, "", SlotKind::Hello, "Windows Hello")?)
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_unlock_hello(app: AppHandle, id: String) -> CmdResult<Vec<String>> {
    blocking(move || {
        let path = app.state::<AppState>().config().vault(&id)?.path.clone();
        let secret = fido::secret_for(&read_header(&path)?, SlotKind::Hello, &mut *hello_key()?, "")?;
        unlock_with(&app, &id, SlotKind::Hello, &Factors::secret(&secret))
    })
    .await
}

/// A Flatpak has no access to the device.
fn available() -> bool {
    cfg!(target_os = "linux") && !std::path::Path::new("/.flatpak-info").exists()
}

fn key() -> CmdResult<Box<dyn fido::SecurityKey>> {
    #[cfg(target_os = "linux")]
    if available() {
        return Ok(Box::new(usb::Usb));
    }
    Err(CmdError::invalid("security keys are not available here"))
}

#[tauri::command]
pub fn security_key_available() -> bool {
    available()
}

#[tauri::command]
pub async fn vault_enable_security_key(app: AppHandle, id: String, auth: Reauth, pin: Zeroizing<String>) -> CmdResult<()> {
    blocking(move || {
        let mut key = key()?;
        app.state::<AppState>().with(&id, |v| {
            auth.check(&app, v)?;
            Ok(fido::enroll(v, &mut *key, &pin)?)
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_unlock_security_key(app: AppHandle, id: String, pin: Zeroizing<String>) -> CmdResult<Vec<String>> {
    blocking(move || {
        let path = app.state::<AppState>().config().vault(&id)?.path.clone();
        let secret = fido::secret_for(&read_header(&path)?, SlotKind::Fido2, &mut *key()?, &pin)?;
        unlock_with(&app, &id, SlotKind::Fido2, &Factors::secret(&secret))
    })
    .await
}
