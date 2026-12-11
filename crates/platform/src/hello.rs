//! Windows Hello keys. A key pair held for this user (in the TPM where there is one) signs only
//! after a face, fingerprint or PIN check. Its signatures are deterministic, so signing the same
//! salt again gives back the same secret.
//!
//! **Never run on a computer with Windows Hello.** Callers must check that a second signature
//! matches the first before relying on it.

use windows::Security::Credentials::{KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::core::{Array, HSTRING};
use zeroize::Zeroizing;

fn failed(e: windows::core::Error) -> String {
    format!("Windows Hello failed: {}", e.message())
}

fn check(status: KeyCredentialStatus) -> Result<(), String> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::NotFound => Err("this computer has no Windows Hello key for this vault".into()),
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => Err("Windows Hello was cancelled".into()),
        KeyCredentialStatus::SecurityDeviceLocked => Err("Windows Hello is locked; sign in to Windows again".into()),
        _ => Err("Windows Hello failed".into()),
    }
}

pub fn available() -> bool {
    KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
}

pub fn create(name: &str) -> Result<(), String> {
    let result = KeyCredentialManager::RequestCreateAsync(&HSTRING::from(name), KeyCredentialCreationOption::FailIfExists)
        .and_then(|op| op.join())
        .map_err(failed)?;
    check(result.Status().map_err(failed)?)
}

fn open(name: &str) -> Result<KeyCredential, String> {
    let result = KeyCredentialManager::OpenAsync(&HSTRING::from(name)).and_then(|op| op.join()).map_err(failed)?;
    check(result.Status().map_err(failed)?)?;
    result.Credential().map_err(failed)
}

/// The named key's signature over `data`. Asks the person to verify themselves.
pub fn sign(name: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let buffer = CryptographicBuffer::CreateFromByteArray(data).map_err(failed)?;
    let result = open(name)?.RequestSignAsync(&buffer).and_then(|op| op.join()).map_err(failed)?;
    check(result.Status().map_err(failed)?)?;
    let mut bytes = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&result.Result().map_err(failed)?, &mut bytes).map_err(failed)?;
    Ok(Zeroizing::new(bytes.to_vec()))
}
