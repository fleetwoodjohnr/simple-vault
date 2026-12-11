//! Shared by Simple Vault and Simple Vault Reader. The window is treated as untrusted: it never
//! names a file path. Paths come only from native dialogs, drag and drop or the command line,
//! and the window refers to them by token.

pub mod ops;
pub mod packages;
pub mod picks;

use serde::Serialize;
use simple_vault_core::Error;

#[derive(Debug, Serialize)]
pub struct CmdError {
    pub code: &'static str,
    pub message: String,
}

impl CmdError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        CmdError { code, message: message.into() }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid", message)
    }
}

impl From<Error> for CmdError {
    fn from(e: Error) -> Self {
        CmdError::new(e.code(), e.to_string())
    }
}

impl From<simple_vault_core::crypto::Error> for CmdError {
    fn from(e: simple_vault_core::crypto::Error) -> Self {
        Error::from(e).into()
    }
}

impl From<std::io::Error> for CmdError {
    fn from(e: std::io::Error) -> Self {
        CmdError::new("io", e.to_string())
    }
}

pub type CmdResult<T> = Result<T, CmdError>;

/// Runs slow work (key derivation, file encryption) off the interface threads.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> CmdResult<T> + Send + 'static) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| CmdError::new("internal", "the operation stopped unexpectedly"))?
}

/// Locks a mutex even if a thread panicked while holding it.
pub fn locked<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
