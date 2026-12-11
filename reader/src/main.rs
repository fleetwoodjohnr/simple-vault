// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// Only release builds harden the process.
#[cfg(debug_assertions)]
use simple_vault_platform as _;
use simple_vault_shell::ops::Ops;
use simple_vault_shell::packages::Packages;
use simple_vault_shell::picks::{Picks, from_args};
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, WindowEvent};

fn receive(app: &AppHandle, args: Vec<String>, cwd: &std::path::Path) {
    if app.state::<Picks>().push_incoming(from_args(args, cwd), false) {
        let _ = app.emit("incoming", ());
    }
}

fn main() {
    #[cfg(not(debug_assertions))]
    simple_vault_platform::harden_process();
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_focus();
            }
            receive(app, args, std::path::Path::new(&cwd));
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(Picks::default())
        .manage(Ops::default())
        .manage(Packages::default())
        .setup(|app| {
            let cwd = std::env::current_dir().unwrap_or_default();
            receive(app.handle(), std::env::args().collect(), &cwd);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
                let picked = window.app_handle().state::<Picks>().add(paths.clone());
                let _ = window.emit("dropped", picked);
            }
        })
        .invoke_handler(tauri::generate_handler![
            simple_vault_shell::picks::pick,
            simple_vault_shell::picks::take_incoming,
            simple_vault_shell::ops::cancel_op,
            simple_vault_shell::packages::package_peek,
            simple_vault_shell::packages::package_open,
            simple_vault_shell::packages::package_close,
            simple_vault_shell::packages::package_verify,
            simple_vault_shell::packages::package_extract,
            simple_vault_shell::packages::package_preview,
        ])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("simple-vault-reader: cannot start: {e}");
        std::process::exit(1);
    }
}
