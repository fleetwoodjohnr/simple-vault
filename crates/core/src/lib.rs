//! Core of Simple Vault. Everything that touches secrets or the disk lives here or in
//! `simple-vault-crypto`; the user interfaces only call into it.

#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod backup;
pub mod config;
#[cfg(test)]
mod damaged;
pub mod drive;
pub mod export;
pub mod fido;
pub mod files;
pub mod generate;
pub mod health;
pub mod import;
pub mod items;
pub mod model;
pub mod otp;
pub mod package;
pub mod paths;
pub mod safe;
pub mod sync;
pub mod update;
pub mod vault;
pub mod web;

pub use simple_vault_crypto as crypto;
pub use uuid::Uuid;
pub use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Crypto(simple_vault_crypto::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("damaged data: {0}")]
    Corrupt(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0} was not found")]
    NotFound(&'static str),
    #[error("this vault is in use by another program, or by a sync that has not finished stopping")]
    Busy,
    #[error("cancelled")]
    Cancelled,
    #[error("the remote storage: {0}")]
    Remote(String),
}

impl Error {
    /// A stable identifier for the user interface and the CLI.
    pub fn code(&self) -> &'static str {
        use simple_vault_crypto::Error as C;
        match self {
            Error::Crypto(C::Auth) => "auth",
            Error::Crypto(C::Params) => "invalid",
            Error::Crypto(C::Format(_)) | Error::Corrupt(_) => "corrupt",
            Error::Crypto(C::Io(_)) | Error::Io(_) => "io",
            Error::Invalid(_) => "invalid",
            Error::NotFound(_) => "not-found",
            Error::Busy => "busy",
            Error::Cancelled => "cancelled",
            Error::Remote(_) => "network",
        }
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Error::Invalid(msg.into())
    }
}

impl From<simple_vault_crypto::Error> for Error {
    fn from(e: simple_vault_crypto::Error) -> Self {
        match e {
            simple_vault_crypto::Error::Io(e) => Error::Io(e),
            e => Error::Crypto(e),
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        // serde_json messages can quote the offending input, which may be secret.
        Error::Corrupt(format!("invalid data at line {} column {}", e.line(), e.column()))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Milliseconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}
