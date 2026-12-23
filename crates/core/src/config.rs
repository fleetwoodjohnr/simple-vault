//! `app.json`: which vaults this computer knows and its preferences. Holds no secrets, but it
//! does reveal vault locations and names.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::{AppPaths, write_private};
use crate::vault::{read_header, vault_dir};
use crate::{Error, Result, now};

const FAILURES_KEPT: usize = 100;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupPlan {
    pub dir: Option<PathBuf>,
    /// 0 = only by hand.
    pub every_hours: u32,
    /// Incremental backups kept; 0 = all.
    pub keep: u32,
    pub last: i64,
}

impl BackupPlan {
    pub fn due(&self, at: i64) -> bool {
        self.dir.is_some() && self.every_hours > 0 && at - self.last >= i64::from(self.every_hours) * 3_600_000
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultRef {
    pub id: String,
    pub path: PathBuf,
    pub color: String,
    pub icon: String,
    pub backup: BackupPlan,
}

impl VaultRef {
    pub fn name(&self) -> String {
        self.path.file_name().map_or_else(|| "Vault".into(), |n| n.to_string_lossy().into_owned())
    }

    /// False when the drive or folder is not there at the moment.
    pub fn available(&self) -> bool {
        self.path.join(crate::vault::HEADER_FILE).is_file()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// 0 = never clear.
    pub clipboard_seconds: u32,
    pub default_vault: Option<String>,
    pub close_to_tray: bool,
    pub content_protection: bool,
    pub update_check: bool,
    /// "stable" or "beta".
    pub update_channel: String,
    pub update_interval_hours: u32,
    /// System-wide shortcut that opens quick search, such as `CommandOrControl+Shift+Space`.
    /// Empty: none.
    pub global_shortcut: String,
    pub notifications: bool,
    /// Started hidden when the person logs in, so the browser extension can reach it.
    pub start_at_login: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            clipboard_seconds: 30,
            default_vault: None,
            close_to_tray: false,
            content_protection: true,
            update_check: true,
            // Pre-1.0 releases are betas, so a pre-1.0 copy follows the beta channel.
            update_channel: if env!("CARGO_PKG_VERSION").starts_with("0.") { "beta" } else { "stable" }.into(),
            update_interval_hours: 24,
            global_shortcut: String::new(),
            notifications: true,
            start_at_login: false,
        }
    }
}

/// A browser extension allowed to ask for logins.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pairing {
    pub name: String,
    pub origin: String,
    /// SHA-256 of the extension's token.
    pub token: String,
    pub added: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Browser {
    pub enabled: bool,
    pub pairings: Vec<Pairing>,
    /// The ID of a Firefox extension the person had signed for themselves, accepted beside ours.
    pub firefox_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Names this computer's snapshots so synced vaults can be merged.
    pub device: String,
    pub vaults: Vec<VaultRef>,
    pub prefs: Prefs,
    pub browser: Browser,
    /// Interface preferences owned by the frontend (theme, layout, shortcuts).
    pub ui: serde_json::Value,
    /// Failed unlock attempts not yet written into the (locked) vault's log: id and time.
    pub failures: Vec<(String, i64)>,
    pub update_last_check: i64,
    /// Newest release information seen on each channel, so that older files are refused.
    pub update_seen: std::collections::BTreeMap<String, i64>,
}

fn file(paths: &AppPaths) -> PathBuf {
    paths.config.join("app.json")
}

fn short_id() -> String {
    hex::encode(simple_vault_crypto::random::<4>())
}

impl Config {
    pub fn load(paths: &AppPaths) -> Result<Config> {
        let mut config: Config = match fs::read(file(paths)) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(c) => c,
                Err(e) => {
                    // Keep the unreadable file for the user instead of overwriting it.
                    let _ = fs::rename(file(paths), paths.config.join(format!("app.json.damaged-{}", now())));
                    return Err(Error::Corrupt(format!("the settings file was damaged and has been set aside: {e}")));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(e) => return Err(e.into()),
        };
        if config.device.is_empty() {
            config.device = short_id();
        }
        Ok(config)
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure()?;
        Ok(write_private(&file(paths), &serde_json::to_vec_pretty(self)?)?)
    }

    pub fn vault(&self, id: &str) -> Result<&VaultRef> {
        self.vaults.iter().find(|v| v.id == id).ok_or(Error::NotFound("that vault"))
    }

    pub fn vault_mut(&mut self, id: &str) -> Result<&mut VaultRef> {
        self.vaults.iter_mut().find(|v| v.id == id).ok_or(Error::NotFound("that vault"))
    }

    /// Remembers the vault at `path` (its folder or header file). Returns its local ID.
    pub fn add(&mut self, path: &Path) -> Result<String> {
        let dir = vault_dir(path);
        read_header(&dir)?;
        let dir = fs::canonicalize(&dir)?;
        if let Some(known) = self.vaults.iter().find(|v| v.path == dir) {
            return Ok(known.id.clone());
        }
        let id = short_id();
        self.vaults.push(VaultRef { id: id.clone(), path: dir, ..Default::default() });
        Ok(id)
    }

    /// Stops listing a vault. Its files are not touched.
    pub fn forget(&mut self, id: &str) {
        self.vaults.retain(|v| v.id != id);
        self.failures.retain(|(v, _)| v != id);
        if self.prefs.default_vault.as_deref() == Some(id) {
            self.prefs.default_vault = None;
        }
    }

    pub fn record_failure(&mut self, id: &str) {
        self.failures.push((id.to_string(), now()));
        if self.failures.len() > FAILURES_KEPT {
            self.failures.remove(0);
        }
    }

    pub fn take_failures(&mut self, id: &str) -> Vec<i64> {
        let times = self.failures.iter().filter(|(v, _)| v == id).map(|(_, t)| *t).collect();
        self.failures.retain(|(v, _)| v != id);
        times
    }

    /// Seconds to wait before the next unlock attempt. Slows guessing at this keyboard; it
    /// cannot slow someone who copied the vault.
    pub fn throttle_seconds(&self, id: &str, at: i64) -> u64 {
        let recent: Vec<i64> = self.failures.iter().filter(|(v, t)| v == id && at - t < 600_000).map(|(_, t)| *t).collect();
        if recent.len() < 3 {
            return 0;
        }
        let wait = (1u64 << (recent.len() - 3).min(5)) * 1000;
        let since = (at - recent.iter().max().copied().unwrap_or(0)).max(0) as u64;
        wait.saturating_sub(since).div_ceil(1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Vault;
    use crate::vault::tests::options;

    #[test]
    fn remembers_vaults_and_throttles_guesses() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::under(tmp.path());
        let mut c = Config::load(&paths).unwrap();
        assert_eq!(c.device.len(), 8);
        assert!(c.add(tmp.path()).is_err());
        Vault::create(&tmp.path().join("Work"), b"pw", &options(), &c.device).unwrap();
        let id = c.add(&tmp.path().join("Work/vault.svault")).unwrap();
        assert_eq!(c.add(&tmp.path().join("Work")).unwrap(), id);
        assert_eq!(c.vault(&id).unwrap().name(), "Work");
        c.save(&paths).unwrap();
        assert_eq!(Config::load(&paths).unwrap().vaults.len(), 1);

        for _ in 0..2 {
            c.record_failure(&id);
        }
        assert_eq!(c.throttle_seconds(&id, now()), 0);
        for _ in 0..10 {
            c.record_failure(&id);
        }
        assert!((30..=32).contains(&c.throttle_seconds(&id, now())));
        assert_eq!(c.throttle_seconds(&id, now() + 700_000), 0);
        assert_eq!(c.take_failures(&id).len(), 12);
        c.forget(&id);
        assert!(c.vaults.is_empty());
    }

    #[test]
    fn a_damaged_settings_file_is_kept_aside() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::under(tmp.path());
        paths.ensure().unwrap();
        fs::write(file(&paths), b"{not json").unwrap();
        assert!(Config::load(&paths).is_err());
        assert!(Config::load(&paths).is_ok());
        assert!(fs::read_dir(&paths.config).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains("damaged")));
    }
}
