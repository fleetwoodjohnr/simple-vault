//! Creating, unlocking, locking and securing vaults; app preferences.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use simple_vault_core::config::{BackupPlan, Config, Prefs};
use simple_vault_core::crypto::{Cipher, Factors, Kdf, Key, Profile, SlotKind, new_keyfile, parse_recovery_code};
use simple_vault_core::model::{Event, ItemKind, Settings};
use simple_vault_core::package;
use simple_vault_core::paths::write_private;
use simple_vault_core::vault::{CreateOptions, HEADER_FILE, Report, Vault, read_header};
use simple_vault_core::{Zeroizing, files, items, now, safe};
use simple_vault_shell::ops::Operation;
use simple_vault_shell::packages::keyfile;
use simple_vault_shell::picks::Picks;
use simple_vault_shell::{CmdError, CmdResult, blocking, locked};
use tauri::{AppHandle, Manager, State};

use crate::state::{AppState, lock};

// ---------- app ----------

#[derive(Serialize)]
pub struct VaultStatus {
    id: String,
    name: String,
    path: String,
    color: String,
    icon: String,
    available: bool,
    unlocked: bool,
    backup: BackupPlan,
}

#[derive(Serialize)]
pub struct KindInfo {
    kind: ItemKind,
    label: &'static str,
    template: Vec<(&'static str, simple_vault_core::model::FieldKind)>,
}

#[derive(Serialize)]
pub struct ProfileInfo {
    name: Profile,
    cipher: Cipher,
    cipher_name: &'static str,
    kdf: Kdf,
}

#[derive(Serialize)]
pub struct Info {
    version: &'static str,
    platform: &'static str,
    portable: bool,
    tray: bool,
    /// Whether it can start itself at login here.
    autostart: bool,
    default_folder: String,
    vaults: Vec<VaultStatus>,
    prefs: Prefs,
    ui: serde_json::Value,
    kinds: Vec<KindInfo>,
    profiles: Vec<ProfileInfo>,
    ciphers: Vec<(Cipher, &'static str)>,
    notice: Option<String>,
}

#[tauri::command]
pub fn app_info(app: AppHandle, state: State<'_, AppState>) -> Info {
    let config = state.config();
    Info {
        version: super::update::VERSION,
        platform: std::env::consts::OS,
        portable: state.paths.portable,
        tray: app.tray_by_id("tray").is_some(),
        autostart: crate::integrate::autostart_available(),
        default_folder: state.paths.data.display().to_string(),
        vaults: config
            .vaults
            .iter()
            .map(|v| VaultStatus {
                id: v.id.clone(),
                name: v.name(),
                path: v.path.display().to_string(),
                color: v.color.clone(),
                icon: v.icon.clone(),
                available: v.available(),
                unlocked: state.is_open(&v.id),
                backup: v.backup.clone(),
            })
            .collect(),
        prefs: config.prefs,
        ui: config.ui,
        kinds: ItemKind::ALL.into_iter().map(|k| KindInfo { kind: k, label: k.label(), template: k.template() }).collect(),
        profiles: Profile::ALL
            .into_iter()
            .map(|p| ProfileInfo { name: p, cipher: p.cipher(), cipher_name: p.cipher().name(), kdf: p.kdf() })
            .collect(),
        ciphers: Cipher::ALL.into_iter().map(|c| (c, c.name())).collect(),
        notice: locked(&state.notice).take(),
    }
}

#[tauri::command]
pub fn set_prefs(app: AppHandle, state: State<'_, AppState>, prefs: Prefs) -> CmdResult<()> {
    if !matches!(prefs.update_channel.as_str(), "stable" | "beta") {
        return Err(CmdError::invalid("unknown update channel"));
    }
    if prefs.global_shortcut != state.config().prefs.global_shortcut {
        crate::apply_global_shortcut(&app, &prefs.global_shortcut)
            .map_err(|e| CmdError::invalid(format!("that shortcut cannot be used: {e}")))?;
    }
    if prefs.start_at_login != state.config().prefs.start_at_login {
        crate::integrate::autostart(prefs.start_at_login)?;
    }
    state.update_config(|c| {
        c.prefs = prefs.clone();
        Ok(())
    })?;
    crate::apply_window_prefs(&app, &prefs);
    Ok(())
}

/// `None` where there is no file-manager menu to add to.
#[tauri::command]
pub fn integration_get() -> Option<bool> {
    crate::integrate::status()
}

#[tauri::command]
pub fn integration_set(enabled: bool) -> CmdResult<()> {
    Ok(crate::integrate::set(enabled)?)
}

#[tauri::command]
pub fn set_ui(state: State<'_, AppState>, ui: serde_json::Value) -> CmdResult<()> {
    if ui.to_string().len() > 64 * 1024 {
        return Err(CmdError::invalid("interface settings are too large"));
    }
    state.update_config(|c| {
        c.ui = ui;
        Ok(())
    })
}

// ---------- creating and opening ----------

/// A profile, or a custom cipher and key derivation.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Strength {
    Profile { profile: Profile },
    Custom { cipher: Cipher, kdf: Kdf },
}

impl Strength {
    pub fn get(&self) -> CmdResult<(Cipher, Kdf)> {
        let (cipher, kdf) = match *self {
            Strength::Profile { profile } => (profile.cipher(), profile.kdf()),
            Strength::Custom { cipher, kdf } => (cipher, kdf),
        };
        kdf.validate()?;
        Ok((cipher, kdf))
    }
}

#[derive(Debug, Deserialize)]
pub struct NewVault {
    name: String,
    /// Picked parent folder; the app's data folder if absent.
    folder: Option<u32>,
    password: Zeroizing<String>,
    strength: Strength,
    keyfile: Option<u32>,
    recovery: bool,
}

#[derive(Serialize)]
pub struct Created {
    id: String,
    recovery_code: Option<Zeroizing<String>>,
}

fn vault_path(app: &AppHandle, folder: Option<u32>, name: &str) -> CmdResult<PathBuf> {
    let parent = match folder {
        Some(token) => app.state::<Picks>().path(token)?,
        None => app.state::<AppState>().paths.data.clone(),
    };
    let name = safe::name(name.trim())?;
    Ok(parent.join(safe::platform_name(name)))
}

#[tauri::command]
pub async fn vault_create(app: AppHandle, vault: NewVault) -> CmdResult<Created> {
    blocking(move || {
        let state = app.state::<AppState>();
        let (cipher, kdf) = vault.strength.get()?;
        let key = keyfile(&app.state::<Picks>(), vault.keyfile)?;
        let dir = vault_path(&app, vault.folder, &vault.name)?;
        let device = state.config().device;
        let options = CreateOptions { cipher, kdf, keyfile: key.as_ref(), recovery: vault.recovery };
        let (created, code) = Vault::create(&dir, vault.password.as_bytes(), &options, &device)?;
        let id = state.update_config(|c| {
            let id = c.add(&dir)?;
            if c.prefs.default_vault.is_none() {
                c.prefs.default_vault = Some(id.clone());
            }
            Ok(id)
        })?;
        state.insert(&id, created);
        Ok(Created { id, recovery_code: code })
    })
    .await
}

/// Adds an existing vault (its `vault.svault` file or its folder).
#[tauri::command]
pub fn vault_add(picks: State<'_, Picks>, state: State<'_, AppState>, token: u32) -> CmdResult<String> {
    let path = picks.path(token)?;
    state.update_config(|c| Ok(c.add(&path)?))
}

/// Removes a vault from the list. Its files stay where they are.
#[tauri::command]
pub async fn vault_forget(app: AppHandle, id: String) -> CmdResult<()> {
    blocking(move || {
        lock(&app, Some(vec![id.clone()]), "removed");
        if let Some(header) = app.state::<AppState>().config().vault(&id).ok().and_then(|v| read_header(&v.path).ok()) {
            super::device::forget(&super::device::device_slots(&header));
        }
        app.state::<AppState>().update_config(|c| {
            c.forget(&id);
            Ok(())
        })
    })
    .await
}

#[tauri::command]
pub fn vault_style(state: State<'_, AppState>, id: String, color: String, icon: String) -> CmdResult<()> {
    if color.len() > 16 || icon.len() > 32 {
        return Err(CmdError::invalid("invalid appearance"));
    }
    state.update_config(|c| {
        let v = c.vault_mut(&id)?;
        (v.color, v.icon) = (color, icon);
        Ok(())
    })
}

#[derive(Serialize)]
pub struct SlotInfo {
    id: String,
    kind: SlotKind,
    label: String,
    created: i64,
    /// False for another computer's keyring slot.
    here: bool,
}

#[derive(Serialize)]
pub struct Peek {
    cipher: &'static str,
    kdf: Option<Kdf>,
    keyfile: bool,
    hardware: bool,
    slots: Vec<SlotInfo>,
}

fn peek(header: &simple_vault_core::vault::Header, device: &str) -> Peek {
    let pw = header.password_slot();
    Peek {
        cipher: header.cipher.name(),
        kdf: pw.and_then(|s| s.kdf),
        keyfile: pw.is_some_and(|s| s.keyfile),
        hardware: pw.is_some_and(|s| s.needs_hardware()),
        slots: header
            .slots
            .iter()
            .map(|s| SlotInfo {
                id: s.id.iter().map(|b| format!("{b:02x}")).collect(),
                kind: s.kind,
                label: s.label.clone(),
                created: s.created,
                here: s.usable_on(device),
            })
            .collect(),
    }
}

/// What unlocking this vault needs. Readable without the password.
#[tauri::command]
pub fn vault_peek(state: State<'_, AppState>, id: String) -> CmdResult<Peek> {
    let path = state.config().vault(&id)?.path.clone();
    Ok(peek(&read_header(&path)?, &state.config().device))
}

/// Refuses another try while wrong passwords for this vault are too recent.
fn throttle(config: &Config, id: &str) -> CmdResult<()> {
    match config.throttle_seconds(id, now()) {
        0 => Ok(()),
        wait => Err(CmdError::new("throttled", format!("too many attempts: wait {wait} seconds"))),
    }
}

fn failed(state: &AppState, id: &str) -> CmdResult<()> {
    state.update_config(|c| {
        c.record_failure(id);
        Ok(())
    })
}

/// Common to every unlock method: throttling, failure counting and first-run chores.
pub fn unlock_with(app: &AppHandle, id: &str, kind: SlotKind, factors: &Factors) -> CmdResult<Vec<String>> {
    let state = app.state::<AppState>();
    if state.is_open(id) {
        return Ok(Vec::new());
    }
    let config = state.config();
    throttle(&config, id)?;
    let path = config.vault(id)?.path.clone();
    let mut vault = match Vault::unlock(&path, kind, factors, &config.device) {
        Ok(v) => v,
        Err(e) => {
            if e.code() == "auth" {
                failed(&state, id)?;
            }
            return Err(e.into());
        }
    };
    let failures = state.update_config(|c| Ok(c.take_failures(id)))?;
    if vault.catalog.settings.activity_log {
        vault.catalog.log.extend(failures.into_iter().map(|at| Event { at, kind: "unlock-failed".into(), detail: String::new() }));
    }
    vault.log(
        "unlocked",
        match kind {
            SlotKind::Password => "master password",
            SlotKind::Recovery => "recovery key",
            SlotKind::Device => "system keyring",
            SlotKind::Hello => "Windows Hello",
            SlotKind::Fido2 => "security key",
        },
    );
    items::expire_trash(&mut vault)?;
    files::expire_trash(&mut vault)?;
    vault.save()?;
    let warnings = vault.warnings.clone();
    state.insert(id, vault);
    // Warnings are for the person to read, in the window.
    if warnings.is_empty() {
        crate::browser::unlocked(app);
    }
    Ok(warnings)
}

#[tauri::command]
pub async fn vault_unlock(app: AppHandle, id: String, password: String, keyfile_token: Option<u32>) -> CmdResult<Vec<String>> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let key = keyfile(&app.state::<Picks>(), keyfile_token)?;
        let factors = Factors::password(password.as_bytes()).with_keyfile(key.as_ref());
        unlock_with(&app, &id, SlotKind::Password, &factors)
    })
    .await
}

#[tauri::command]
pub async fn vault_unlock_recovery(app: AppHandle, id: String, code: String) -> CmdResult<Vec<String>> {
    let code = Zeroizing::new(code);
    blocking(move || {
        let secret = parse_recovery_code(&code)?;
        unlock_with(&app, &id, SlotKind::Recovery, &Factors::secret(&secret))
    })
    .await
}

#[tauri::command]
pub async fn vault_lock(app: AppHandle, id: Option<String>) -> CmdResult<()> {
    blocking(move || {
        lock(&app, id.map(|i| vec![i]), "manual");
        Ok(())
    })
    .await
}

// ---------- overview and security ----------

#[derive(Serialize)]
pub struct Overview {
    records: usize,
    passwords: usize,
    files: usize,
    folders: usize,
    bytes: u64,
    disk: u64,
    cipher: &'static str,
    kdf: Option<Kdf>,
    keyfile: bool,
    slots: Vec<SlotInfo>,
    settings: Settings,
    warnings: Vec<String>,
}

#[tauri::command]
pub fn vault_overview(state: State<'_, AppState>, id: String) -> CmdResult<Overview> {
    let device = state.config().device;
    state.with(&id, |v| {
        let live_items = || v.catalog.items.values().filter(|i| i.meta.trashed.is_none());
        let live_nodes = || v.catalog.nodes.values().filter(|n| n.meta.trashed.is_none());
        let p = peek(v.header(), &device);
        Ok(Overview {
            records: live_items().count(),
            passwords: live_items().filter(|i| i.password().is_some()).count(),
            files: live_nodes().filter(|n| !n.is_dir()).count(),
            folders: live_nodes().filter(|n| n.is_dir()).count(),
            bytes: v.catalog.versions().map(|x| x.size).sum(),
            disk: v.disk_usage(),
            cipher: p.cipher,
            kdf: p.kdf,
            keyfile: p.keyfile,
            slots: p.slots,
            settings: v.catalog.settings.clone(),
            warnings: v.warnings.clone(),
        })
    })
}

/// Asks for the master password again before something sensitive.
pub fn reauth(vault: &Vault, password: &str, key: Option<&Key>) -> CmdResult<()> {
    if vault.verify(SlotKind::Password, &Factors::password(password.as_bytes()).with_keyfile(key)) {
        Ok(())
    } else {
        Err(CmdError::new("auth", "the password or keyfile is not correct"))
    }
}

#[derive(Debug, Deserialize)]
pub struct Reauth {
    pub password: Zeroizing<String>,
    pub keyfile: Option<u32>,
}

impl Reauth {
    pub fn check(&self, app: &AppHandle, vault: &Vault) -> CmdResult<Option<Key>> {
        let key = keyfile(&app.state::<Picks>(), self.keyfile)?;
        // Slowed down as on the lock screen, or this would be the faster place to guess.
        let state = app.state::<AppState>();
        let config = state.config();
        let id = config.vaults.iter().find(|v| v.path == vault.dir()).map_or("", |v| v.id.as_str());
        throttle(&config, id)?;
        if let Err(e) = reauth(vault, &self.password, key.as_ref()) {
            failed(&state, id)?;
            return Err(e);
        }
        Ok(key)
    }
}

/// Settings changes that weaken protection need the password.
fn weakens(old: &Settings, new: &Settings) -> bool {
    (old.auto_lock_minutes != 0 && (new.auto_lock_minutes == 0 || new.auto_lock_minutes > old.auto_lock_minutes))
        || (old.lock_on_sleep && !new.lock_on_sleep)
        || (old.lock_on_screen_lock && !new.lock_on_screen_lock)
        || (old.lock_on_minimize && !new.lock_on_minimize)
        || (old.lock_on_close && !new.lock_on_close)
        || (old.reauth_reveal && !new.reauth_reveal)
        || (old.activity_log && !new.activity_log)
}

#[tauri::command]
pub async fn vault_set_settings(app: AppHandle, id: String, mut settings: Settings, auth: Option<Reauth>) -> CmdResult<()> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            if weakens(&v.catalog.settings, &settings) {
                auth.as_ref().ok_or_else(|| CmdError::new("reauth", "confirm your master password"))?.check(&app, v)?;
            }
            settings.modified = now();
            if !settings.index_contents {
                // Turning content search off removes the indexed text.
                for node in v.catalog.nodes.values_mut() {
                    if let simple_vault_core::model::NodeData::File { versions } = &mut node.data {
                        versions.iter_mut().for_each(|x| x.text = None);
                    }
                }
            }
            v.catalog.settings = settings.clone();
            v.log("security-change", "vault settings");
            Ok(v.save()?)
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_change_password(
    app: AppHandle,
    id: String,
    auth: Option<Reauth>,
    recovery: Option<String>,
    password: String,
    new_keyfile: Option<u32>,
    kdf: Option<Kdf>,
) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    let recovery = recovery.map(Zeroizing::new);
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            match (&auth, &recovery) {
                (Some(auth), _) => drop(auth.check(&app, v)?),
                // Someone who forgot the password proves ownership with the recovery key.
                (None, Some(code)) => {
                    let secret = parse_recovery_code(code)?;
                    if !v.verify(SlotKind::Recovery, &Factors::secret(&secret)) {
                        return Err(CmdError::new("auth", "that recovery key does not open this vault"));
                    }
                }
                (None, None) => return Err(CmdError::new("reauth", "confirm your master password")),
            }
            let key = keyfile(&app.state::<Picks>(), new_keyfile)?;
            let kdf = kdf.or_else(|| v.header().password_slot().and_then(|s| s.kdf)).unwrap_or_else(|| Profile::Strong.kdf());
            Ok(v.change_password(password.as_bytes(), key.as_ref(), kdf, None)?)
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_new_recovery(app: AppHandle, id: String, auth: Reauth) -> CmdResult<Zeroizing<String>> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            auth.check(&app, v)?;
            Ok(v.new_recovery()?)
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_remove_slot(app: AppHandle, id: String, auth: Reauth, slot: String) -> CmdResult<()> {
    blocking(move || {
        let mut raw = [0u8; 16];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = slot
                .get(i * 2..i * 2 + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| CmdError::invalid("unknown unlock method"))?;
        }
        app.state::<AppState>().with(&id, |v| {
            auth.check(&app, v)?;
            let device = super::device::device_slots(v.header()).contains(&raw);
            v.remove_slot(&raw)?;
            if device {
                super::device::forget(&[raw]);
            }
            Ok(())
        })
    })
    .await
}

/// Full key rotation, preceded by a single-file backup in `backup_to`.
#[tauri::command]
pub async fn vault_rotate(
    app: AppHandle,
    id: String,
    auth: Reauth,
    strength: Strength,
    backup_to: u32,
    op: u32,
) -> CmdResult<Option<Zeroizing<String>>> {
    blocking(move || {
        let (cipher, kdf) = strength.get()?;
        let folder = app.state::<Picks>().path(backup_to)?;
        app.state::<AppState>().with(&id, |v| {
            let key = auth.check(&app, v)?;
            let bytes: u64 = v.catalog.versions().map(|x| x.size).sum();
            let mut operation = Operation::start(&app, op, bytes * 2);
            let backup = folder.join(format!("{} before key rotation {}.svbackup", v.name(), now()));
            simple_vault_core::backup::full(v, &backup, &mut operation.callback())?;
            let devices = super::device::device_slots(v.header());
            let code = v.rotate(auth.password.as_bytes(), key.as_ref(), kdf, cipher, &mut operation.callback())?;
            super::device::forget(&devices);
            Ok(code)
        })
    })
    .await
}

#[tauri::command]
pub async fn vault_check(app: AppHandle, id: String, op: u32) -> CmdResult<Report> {
    blocking(move || {
        app.state::<AppState>().with(&id, |v| {
            let mut operation = Operation::start(&app, op, v.catalog.versions().map(|x| x.size).sum());
            Ok(v.check(&mut operation.callback())?)
        })
    })
    .await
}

#[tauri::command]
pub fn vault_log(state: State<'_, AppState>, id: String) -> CmdResult<Vec<Event>> {
    state.with(&id, |v| Ok(v.catalog.log.iter().rev().cloned().collect()))
}

/// Writes a new random keyfile to the picked path, which must not exist.
#[tauri::command]
pub fn keyfile_new(picks: State<'_, Picks>, token: u32) -> CmdResult<()> {
    let path = picks.path(token)?;
    if path.exists() || path.file_name().is_some_and(|n| n == HEADER_FILE) {
        return Err(CmdError::invalid("choose a new file name"));
    }
    Ok(write_private(&path, new_keyfile().as_bytes())?)
}

/// How long one unlock takes on this computer.
#[tauri::command]
pub async fn benchmark(kdf: Kdf) -> CmdResult<u64> {
    blocking(move || {
        let started = std::time::Instant::now();
        kdf.derive(b"benchmark", &[0u8; 32])?;
        Ok(started.elapsed().as_millis() as u64)
    })
    .await
}

/// Input in the window postpones the idle lock.
#[tauri::command]
pub fn activity(state: State<'_, AppState>) {
    state.active();
}

/// Checks that a written-down recovery key still opens the vault.
#[tauri::command]
pub async fn vault_verify_recovery(app: AppHandle, id: String, code: String) -> CmdResult<bool> {
    let code = Zeroizing::new(code);
    blocking(move || {
        let secret = parse_recovery_code(&code)?;
        app.state::<AppState>().with(&id, |v| Ok(v.verify(SlotKind::Recovery, &Factors::secret(&secret))))
    })
    .await
}

fn recovery_sheet(state: &AppState, id: &str, code: &str) -> CmdResult<Zeroizing<String>> {
    parse_recovery_code(code)?;
    let config = state.config();
    let vault = config.vault(id)?;
    let sheet = Zeroizing::new(format!(
        "SIMPLE VAULT RECOVERY KEY\n\n\
         Vault:    {}\n\
         Location: {}\n\n\
         Recovery key:\n\n    {}\n\n\
         This key opens the vault without the master password or keyfile.\n\
         Anyone who has it and a copy of the vault can read everything in it.\n\n\
         To use it: open Simple Vault, choose this vault, select \"Use recovery key\",\n\
         type the key, then set a new master password.\n\n\
         Print this page, store it somewhere safe and delete the file.\n\
         Making a new recovery key cancels this one. Nobody can recover a vault if both\n\
         the password and the recovery key are lost.\n",
        vault.name(),
        vault.path.display(),
        code,
    ));
    Ok(sheet)
}

/// Writes the recovery sheet to the picked file: as plain text to print, or, with a password, as an
/// encrypted `.svfile` that Simple Vault or the Reader opens.
#[tauri::command]
pub async fn recovery_save(app: AppHandle, id: String, code: String, token: u32, password: Option<Zeroizing<String>>) -> CmdResult<()> {
    let code = Zeroizing::new(code);
    blocking(move || {
        let sheet = recovery_sheet(&app.state::<AppState>(), &id, &code)?;
        let mut path = app.state::<Picks>().path(token)?;
        let Some(password) = password else {
            return Ok(write_private(&path, sheet.as_bytes())?);
        };
        if password.chars().count() < 8 {
            return Err(CmdError::invalid("use at least 8 characters"));
        }
        if path.extension().is_none_or(|e| e != "svfile") {
            let mut name = path.into_os_string();
            name.push(".svfile");
            path = name.into();
        }
        let options = package::Options {
            password: password.as_bytes(),
            keyfile: None,
            cipher: Profile::Strong.cipher(),
            kdf: Profile::Strong.kdf(),
            compression: package::Compression::None,
            kind: package::Kind::File,
            volume_size: None,
        };
        let source = package::Source {
            path: "recovery-key.txt".into(),
            mtime: now(),
            mode: 0,
            open: Some(Box::new(|| Ok(Box::new(sheet.as_bytes()) as Box<dyn std::io::Read>))),
        };
        Ok(package::create(&path, &[source], &options, &mut |_| true)?)
    })
    .await
}
