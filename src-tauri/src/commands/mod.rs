//! IPC adapters. The window is untrusted: arguments are validated here or by the core, secrets
//! are returned only when one field is explicitly revealed, and errors cross as
//! `{ code, message }`.

pub mod backups;
pub mod browser;
pub mod device;
pub mod drive;
pub mod exchange;
pub mod fido;
pub mod files;
pub mod health;
pub mod items;
pub mod sync;
pub mod update;
pub mod vaults;
