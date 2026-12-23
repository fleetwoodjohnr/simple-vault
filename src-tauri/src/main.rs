// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod browser;
mod commands;
mod drive;
mod integrate;
mod net;
mod sign;
mod state;

use simple_vault_core::config::Prefs;
use simple_vault_core::model::Settings;
use simple_vault_core::paths::AppPaths;
use simple_vault_shell::ops::Ops;
use simple_vault_shell::packages::Packages;
use simple_vault_shell::picks::{Picks, from_args};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, RunEvent, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};
use tauri_plugin_notification::NotificationExt;

use state::AppState;

fn fatal(what: &str, e: impl std::fmt::Display) -> ! {
    eprintln!("simple-vault: {what}: {e}");
    std::process::exit(1);
}

pub fn apply_window_prefs(app: &AppHandle, prefs: &Prefs) {
    if let Some(window) = app.get_webview_window("main") {
        // Windows and macOS keep protected windows out of screenshots; Linux has no equivalent.
        let _ = window.set_content_protected(prefs.content_protection);
    }
}

fn show(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Replaces the system-wide quick access shortcut.
pub fn apply_global_shortcut(app: &AppHandle, shortcut: &str) -> Result<(), tauri_plugin_global_shortcut::Error> {
    let keys = app.global_shortcut();
    keys.unregister_all()?;
    if !shortcut.is_empty() {
        keys.register(shortcut)?;
    }
    Ok(())
}

/// A system notification, if the person has not turned them off. Never carries vault contents.
pub fn notify(app: &AppHandle, body: &str) {
    if app.state::<AppState>().config().prefs.notifications {
        let _ = app.notification().builder().title("Simple Vault").body(body).show();
    }
}

/// Locks the open vaults whose settings ask for it.
fn lock_where(app: AppHandle, wanted: fn(&Settings) -> bool, reason: &'static str) {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let ids: Vec<String> = state.open_ids().into_iter().filter(|id| state.settings(id).is_some_and(|s| wanted(&s))).collect();
        if !ids.is_empty() {
            state::lock(&app, Some(ids), reason);
        }
    });
}

/// Started at login, to be there for the browser extension: no window until asked for.
fn background(args: &[String]) -> bool {
    args.iter().any(|a| a == "--background")
}

/// Opens files named on a command line (also from a second launch). `--to-vault`: another
/// program (the other Simple Suite apps) asks for them to be saved in a vault.
fn receive(app: &AppHandle, args: Vec<String>, cwd: &std::path::Path) {
    let to_vault = args.iter().any(|a| a == "--to-vault");
    if app.state::<Picks>().push_incoming(from_args(args, cwd), to_vault) {
        let _ = app.emit("incoming", ());
    }
}

/// `--lock-all` or `--lock=<vault id>`, sent by the command-line tool. `None` inside means all.
fn lock_request(args: &[String]) -> Option<Option<Vec<String>>> {
    args.iter().find_map(|a| match a.as_str() {
        "--lock-all" => Some(None),
        a => a.strip_prefix("--lock=").map(|id| Some(vec![id.to_string()])),
    })
}

fn tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItemBuilder::with_id("open", "Open Simple Vault").build(app)?;
    let generate = MenuItemBuilder::with_id("generate", "Generate a password").build(app)?;
    let search = MenuItemBuilder::with_id("search", "Quick search").build(app)?;
    let lock = MenuItemBuilder::with_id("lock", "Lock all vaults").build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "Quit").build(app)?;
    let menu = MenuBuilder::new(app).items(&[&open, &search, &generate]).separator().items(&[&lock, &quit]).build()?;
    let mut builder = TrayIconBuilder::with_id("tray").menu(&menu).tooltip("Simple Vault");
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder
        .on_menu_event(|app, event| match event.id().as_ref() {
            "quit" => app.exit(0),
            "lock" => {
                let app = app.clone();
                tauri::async_runtime::spawn_blocking(move || state::lock(&app, None, "manual"));
            }
            id => {
                show(app);
                let _ = app.emit("command", id.to_string());
            }
        })
        .build(app)?;
    Ok(())
}

fn main() {
    #[cfg(not(debug_assertions))]
    simple_vault_platform::harden_process();
    // Started by a browser: relay for the extension and nothing else. This comes before the
    // single-instance plugin, which would take the browser's arguments for files to open.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(origin) = browser::caller(&args) {
        let paths = AppPaths::from_env().unwrap_or_else(|e| fatal("cannot find application directories", e));
        browser::host(&paths, origin);
        return;
    }
    let paths =
        AppPaths::from_env().and_then(|p| p.ensure().map(|()| p)).unwrap_or_else(|e| fatal("cannot prepare application directories", e));

    let app = tauri::Builder::default()
        // Must be first, so a second launch hands its files to this one.
        .plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
            if let Some(ids) = lock_request(&args) {
                let app = app.clone();
                tauri::async_runtime::spawn_blocking(move || state::lock(&app, ids, "command line"));
                return;
            }
            if background(&args) {
                return;
            }
            show(app);
            receive(app, args, std::path::Path::new(&cwd));
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _, event| {
                    if event.state == ShortcutState::Pressed {
                        show(app);
                        let _ = app.emit("command", "search".to_string());
                    }
                })
                .build(),
        )
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(commands::update::Pending::default())
        .manage(AppState::new(paths))
        .manage(Picks::default())
        .manage(Ops::default())
        .manage(Packages::default())
        .manage(drive::Drives::default())
        .setup(|app| {
            // Reaching here with a lock request means no copy was running: nothing is unlocked.
            if lock_request(&std::env::args().collect::<Vec<_>>()).is_some() {
                std::process::exit(0);
            }
            let handle = app.handle().clone();
            let prefs = handle.state::<AppState>().config().prefs;
            apply_window_prefs(&handle, &prefs);
            if !simple_vault_platform::tray_available() {
                eprintln!("simple-vault: no system tray: no appindicator library");
            } else if let Err(e) = tray(&handle) {
                eprintln!("simple-vault: no system tray: {e}");
            }
            // The window starts hidden (tauri.conf.json). Without a tray it is always shown.
            if !background(&std::env::args().collect::<Vec<_>>()) || handle.tray_by_id("tray").is_none() {
                show(&handle);
            }
            // Again at each start, because an AppImage may have been moved since.
            if prefs.start_at_login
                && let Err(e) = integrate::autostart(true)
            {
                eprintln!("simple-vault: start at login: {e}");
            }
            handle.manage(browser::Server::default());
            if let Err(e) = commands::browser::apply(&handle) {
                eprintln!("simple-vault: browser integration: {}", e.message);
            }
            let shortcut = handle.state::<AppState>().config().prefs.global_shortcut.clone();
            if let Err(e) = apply_global_shortcut(&handle, &shortcut) {
                eprintln!("simple-vault: global shortcut not registered: {e}");
            }
            drive::sweep(&commands::drive::root(&handle.state::<AppState>()));
            state::watch_session(handle.clone());
            state::watch_idle(handle.clone());
            let cwd = std::env::current_dir().unwrap_or_default();
            receive(&handle, std::env::args().collect(), &cwd);
            Ok(())
        })
        .on_window_event(|window, event| {
            let app = window.app_handle().clone();
            match event {
                WindowEvent::DragDrop(DragDropEvent::Drop { paths, position }) => {
                    let picked = app.state::<Picks>().add(paths.clone());
                    let _ = app.emit("dropped", (picked, position.x, position.y));
                }
                WindowEvent::CloseRequested { api, .. } => {
                    // Without a tray there would be no way back to a hidden window.
                    if app.state::<AppState>().config().prefs.close_to_tray && app.tray_by_id("tray").is_some() {
                        api.prevent_close();
                        let _ = window.hide();
                        lock_where(app, |s| s.lock_on_close, "closed");
                    }
                }
                WindowEvent::Focused(false) => {
                    let _ = app.emit("blurred", ());
                    if window.is_minimized().unwrap_or(false) {
                        lock_where(app, |s| s.lock_on_minimize, "minimized");
                    }
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::fido::hello_available,
            commands::fido::vault_enable_hello,
            commands::fido::vault_unlock_hello,
            commands::drive::drive_get,
            commands::drive::drive_open,
            commands::drive::drive_show,
            commands::drive::drive_close,
            simple_vault_shell::picks::pick,
            simple_vault_shell::picks::take_incoming,
            simple_vault_shell::ops::cancel_op,
            simple_vault_shell::packages::package_peek,
            simple_vault_shell::packages::package_open,
            simple_vault_shell::packages::package_close,
            simple_vault_shell::packages::package_verify,
            simple_vault_shell::packages::package_extract,
            simple_vault_shell::packages::package_preview,
            simple_vault_shell::packages::package_change_password,
            simple_vault_shell::packages::package_edit,
            commands::vaults::app_info,
            commands::vaults::activity,
            commands::vaults::vault_verify_recovery,
            commands::vaults::recovery_save,
            commands::vaults::set_prefs,
            commands::vaults::set_ui,
            commands::vaults::vault_create,
            commands::vaults::vault_add,
            commands::vaults::vault_forget,
            commands::vaults::vault_style,
            commands::vaults::vault_peek,
            commands::vaults::vault_unlock,
            commands::vaults::vault_unlock_recovery,
            commands::device::keyring_available,
            commands::device::vault_enable_keyring,
            commands::device::vault_unlock_keyring,
            commands::vaults::vault_lock,
            commands::vaults::vault_overview,
            commands::vaults::vault_set_settings,
            commands::vaults::vault_change_password,
            commands::vaults::vault_new_recovery,
            commands::vaults::vault_remove_slot,
            commands::vaults::vault_rotate,
            commands::vaults::vault_check,
            commands::vaults::vault_log,
            commands::vaults::keyfile_new,
            commands::vaults::benchmark,
            commands::items::items_list,
            commands::items::item_detail,
            commands::items::item_reveal,
            commands::items::item_reveal_history,
            commands::items::item_copy,
            commands::items::item_copy_main,
            commands::items::copy_text,
            commands::items::item_save,
            commands::items::item_bulk,
            commands::items::item_duplicate,
            commands::items::item_trash,
            commands::items::item_purge,
            commands::items::transfer,
            commands::items::search,
            commands::items::item_otp,
            commands::items::item_otp_next,
            commands::items::qr_read,
            commands::items::password_generate,
            commands::items::password_strength,
            commands::items::item_attach,
            commands::items::attachment_export,
            commands::items::item_detach,
            commands::items::open_website,
            commands::items::templates_list,
            commands::items::template_save,
            commands::items::template_delete,
            commands::files::files_list,
            commands::files::folder_new,
            commands::files::node_rename,
            commands::files::node_details,
            commands::files::node_move,
            commands::files::node_duplicate,
            commands::files::node_trash,
            commands::files::node_purge,
            commands::files::files_import,
            commands::files::files_remove_originals,
            commands::sync::sync_get,
            commands::sync::sync_set,
            commands::sync::sync_now,
            commands::sync::sync_download,
            commands::files::files_export,
            commands::files::file_preview,
            commands::files::file_versions,
            commands::files::version_restore,
            commands::files::version_delete,
            commands::files::files_duplicates,
            commands::exchange::import_preview,
            commands::exchange::import_apply,
            commands::exchange::export_records,
            commands::health::health_check,
            commands::health::health_breaches,
            commands::vaults::integration_get,
            commands::vaults::integration_set,
            commands::files::package_create,
            commands::backups::backup_now,
            commands::backups::backup_plan_set,
            commands::backups::backup_run_due,
            commands::backups::backup_list,
            commands::backups::backup_inspect,
            commands::backups::backup_restore,
            commands::browser::browser_get,
            commands::browser::browser_set,
            commands::browser::browser_pair_answer,
            commands::browser::browser_unpair,
            commands::browser::firefox_key,
            commands::browser::firefox_sign,
            commands::fido::security_key_available,
            commands::fido::vault_enable_security_key,
            commands::fido::vault_unlock_security_key,
            commands::update::update_check,
            commands::update::update_install,
        ])
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| fatal("cannot start the user interface", e));

    app.run(|app, event| match event {
        RunEvent::Exit => state::lock(app, None, "exit"),
        // macOS does not start a second copy: opening the app again, hidden since login, asks this one.
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show(app),
        _ => {}
    });
}
