//! Which vaults are unlocked. A vault's keys exist only inside its `Vault` here; locking
//! drops it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use simple_vault_core::config::Config;
use simple_vault_core::model::Settings;
use simple_vault_core::paths::AppPaths;
use simple_vault_core::vault::Vault;
use simple_vault_platform::clipboard::Clipboard;
use simple_vault_shell::ops::Ops;
use simple_vault_shell::packages::Packages;
use simple_vault_shell::{CmdError, CmdResult, locked};
use tauri::{AppHandle, Emitter, Manager};

use crate::drive::Drives;

type Slot = Arc<Mutex<Option<Vault>>>;

pub struct AppState {
    pub paths: AppPaths,
    pub config: Mutex<Config>,
    open: Mutex<HashMap<String, Slot>>,
    /// A copy of each open vault's settings, so that deciding what to lock never waits for a
    /// long operation that holds the vault.
    settings: Mutex<HashMap<String, Settings>>,
    /// Vaults with changes (access times) worth saving when they lock.
    touched: Mutex<HashSet<String>>,
    pub clipboard: Clipboard,
    last_active: Mutex<Instant>,
    /// Set when the settings file could not be read, to tell the person once.
    pub notice: Mutex<Option<String>>,
}

impl AppState {
    pub fn new(paths: AppPaths) -> Self {
        let (config, notice) = match Config::load(&paths) {
            Ok(c) => (c, None),
            // The damaged file has been renamed; a second load starts fresh.
            Err(e) => (Config::load(&paths).unwrap_or_default(), Some(e.to_string())),
        };
        let _ = config.save(&paths);
        AppState {
            paths,
            config: Mutex::new(config),
            open: Mutex::default(),
            settings: Mutex::default(),
            touched: Mutex::default(),
            clipboard: Clipboard::default(),
            last_active: Mutex::new(Instant::now()),
            notice: Mutex::new(notice),
        }
    }

    /// The person did something in the window.
    pub fn active(&self) {
        *locked(&self.last_active) = Instant::now();
    }

    pub fn config(&self) -> Config {
        locked(&self.config).clone()
    }

    /// Changes the settings and writes them.
    pub fn update_config<T>(&self, f: impl FnOnce(&mut Config) -> CmdResult<T>) -> CmdResult<T> {
        let mut g = locked(&self.config);
        let mut next = g.clone();
        let out = f(&mut next)?;
        next.save(&self.paths)?;
        *g = next;
        Ok(out)
    }

    pub fn is_open(&self, id: &str) -> bool {
        locked(&self.open).contains_key(id)
    }

    pub fn open_ids(&self) -> Vec<String> {
        locked(&self.open).keys().cloned().collect()
    }

    /// The settings of an open vault, as of the last time it was used.
    pub fn settings(&self, id: &str) -> Option<Settings> {
        locked(&self.settings).get(id).cloned()
    }

    pub fn insert(&self, id: &str, vault: Vault) {
        locked(&self.settings).insert(id.to_string(), vault.catalog.settings.clone());
        locked(&self.open).insert(id.to_string(), Arc::new(Mutex::new(Some(vault))));
    }

    fn slot(&self, id: &str) -> CmdResult<Slot> {
        locked(&self.open).get(id).cloned().ok_or_else(|| CmdError::new("locked", "the vault is locked"))
    }

    pub fn with<T>(&self, id: &str, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        let slot = self.slot(id)?;
        let mut g = locked(&slot);
        self.used(id, &mut g, f)
    }

    /// `with`, but answers "busy" instead of waiting behind a long operation.
    pub fn try_with<T>(&self, id: &str, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        let slot = self.slot(id)?;
        let mut g = match slot.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(CmdError::new("busy", "That vault is busy; try again shortly.")),
        };
        self.used(id, &mut g, f)
    }

    fn used<T>(&self, id: &str, slot: &mut Option<Vault>, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        let vault = slot.as_mut().ok_or_else(|| CmdError::new("locked", "the vault is locked"))?;
        let out = f(vault);
        locked(&self.settings).insert(id.to_string(), vault.catalog.settings.clone());
        out
    }

    /// Two unlocked vaults at once, for copying between them.
    pub fn with_two<T>(&self, from: &str, to: &str, f: impl FnOnce(&mut Vault, &mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        if from == to {
            return Err(CmdError::invalid("choose another vault"));
        }
        let (a, b) = (self.slot(from)?, self.slot(to)?);
        // Always lock in ID order so two transfers cannot deadlock.
        let (mut ga, mut gb) = if from < to {
            let ga = locked(&a);
            (ga, locked(&b))
        } else {
            let gb = locked(&b);
            (locked(&a), gb)
        };
        let closed = || CmdError::new("locked", "the vault is locked");
        f(ga.as_mut().ok_or_else(closed)?, gb.as_mut().ok_or_else(closed)?)
    }

    pub fn touch(&self, id: &str) {
        locked(&self.touched).insert(id.to_string());
    }

    /// Drops a vault's keys. An operation still holding the vault has been told to stop; the keys
    /// go as soon as it lets go, without holding up the lock screen or quitting.
    fn close(&self, id: &str) -> bool {
        let Some(slot) = locked(&self.open).remove(id) else { return false };
        let touched = locked(&self.touched).remove(id);
        let shut = move |slot: &Mutex<Option<Vault>>| {
            if let Some(mut vault) = locked(slot).take()
                && touched
            {
                vault.log("locked", "");
                let _ = vault.save();
            }
        };
        if matches!(slot.try_lock(), Err(TryLockError::WouldBlock)) {
            std::thread::spawn(move || shut(&slot));
        } else {
            shut(&slot);
        }
        true
    }
}

/// Locks the given vaults (all if `None`), stops running operations and clears the clipboard.
pub fn lock(app: &AppHandle, ids: Option<Vec<String>>, reason: &str) {
    let state = app.state::<AppState>();
    let all = ids.is_none();
    app.state::<Ops>().cancel_all();
    let ids = ids.unwrap_or_else(|| state.open_ids());
    let closed: Vec<String> = ids.iter().filter(|id| state.close(id)).cloned().collect();
    // Packages have no settings of their own: they close whenever anything asks for a lock.
    let packages = app.state::<Packages>().close_all();
    if all || packages || !closed.is_empty() {
        state.clipboard.clear(None);
        let _ = app.emit("locked", (closed, reason));
    }
    // After the vaults, so that a drive being opened right now sees them locked.
    app.state::<Drives>().close(if all { None } else { Some(&ids) });
}

/// Locks when the computer sleeps or its screen locks, for vaults that ask for that.
pub fn watch_session(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let handle = app.clone();
        let result = simple_vault_platform::session_watch::watch(move |reason| {
            let state = handle.state::<AppState>();
            let ids: Vec<String> = state
                .open_ids()
                .into_iter()
                .filter(|id| state.settings(id).is_none_or(|s| if reason == "sleep" { s.lock_on_sleep } else { s.lock_on_screen_lock }))
                .collect();
            let handle = handle.clone();
            // Off the notification thread: locking may wait for a running operation.
            tauri::async_runtime::spawn_blocking(move || {
                // Drives close even for vaults that stay unlocked.
                handle.state::<Drives>().close(None);
                lock(&handle, Some(ids), reason);
                let _ = handle.emit("changed", ());
            });
        })
        .await;
        if let Err(e) = result {
            eprintln!("simple-vault: cannot watch for sleep and screen lock: {e}");
        }
    });
}

/// Locks vaults left idle longer than their setting. Runs in the backend so that a stalled or
/// hidden window cannot keep a vault open.
pub fn watch_idle(app: AppHandle) {
    std::thread::spawn(move || {
        let mut tick = 0u8;
        loop {
            tick = (tick + 1) % 6;
            std::thread::sleep(Duration::from_secs(5));
            let state = app.state::<AppState>();
            // A running import or export counts as use.
            if app.state::<Ops>().busy() {
                state.active();
                continue;
            }
            // Changes another computer made, arriving through a synced folder.
            if tick == 0 {
                let changed = state.open_ids().iter().filter(|id| state.with(id, |v| Ok(v.refresh()?)).unwrap_or(false)).count();
                if changed > 0 {
                    let _ = app.emit("changed", ());
                }
            }
            let idle = locked(&state.last_active).elapsed();
            let ids: Vec<String> = state
                .open_ids()
                .into_iter()
                .filter(|id| {
                    state
                        .settings(id)
                        .is_some_and(|s| s.auto_lock_minutes > 0 && idle >= Duration::from_secs(u64::from(s.auto_lock_minutes) * 60))
                })
                .collect();
            if !ids.is_empty() {
                lock(&app, Some(ids), "idle");
                crate::notify(&app, "Locked after inactivity.");
            }
        }
    });
}
