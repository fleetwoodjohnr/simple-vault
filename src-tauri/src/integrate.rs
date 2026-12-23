//! "Encrypt with Simple Vault" in the file manager's context menu, switched on and off from
//! Settings. Linux: KDE service menu and Nautilus/Nemo scripts. Windows: per-user registry keys.
//! macOS would need a signed Finder extension and is not offered.
//!
//! Also starting hidden at login, for the browser extension: an XDG autostart entry on Linux, the
//! `Run` registry key on Windows and a LaunchAgent on macOS.

#[cfg(any(target_os = "linux", windows))]
const LABEL: &str = "Encrypt with Simple Vault";

/// Runs `reg.exe`, without a console window; whether it succeeded.
#[cfg(windows)]
pub fn reg(args: &[&str]) -> std::io::Result<bool> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Ok(std::process::Command::new("reg").args(args).creation_flags(CREATE_NO_WINDOW).output()?.status.success())
}

#[cfg(target_os = "linux")]
mod platform {
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use simple_vault_core::paths::program;

    use super::LABEL;

    fn files(data: &Path) -> [PathBuf; 3] {
        [
            data.join("kio/servicemenus/simple-vault.desktop"),
            data.join("nautilus/scripts").join(LABEL),
            data.join("nemo/scripts").join(LABEL),
        ]
    }

    /// A program for a desktop entry's `Exec=`: quoted, with backslash escapes, and % doubled.
    fn exec_quoted(program: &str) -> io::Result<String> {
        if program.contains(['\n', '\r']) {
            return Err(io::Error::other("the program path cannot be used in a menu entry"));
        }
        let escaped: String = program
            .chars()
            .flat_map(|c| match c {
                '"' | '`' | '$' | '\\' => vec!['\\', '\\', c],
                '%' => vec!['%', '%'],
                c => vec![c],
            })
            .collect();
        Ok(format!("\"{escaped}\""))
    }

    pub fn install(data: &Path, program: &str) -> io::Result<()> {
        let quoted = exec_quoted(program)?;
        let menu = format!(
            "[Desktop Entry]\nType=Service\nMimeType=all/all;\nActions=encrypt;\n\n\
             [Desktop Action encrypt]\nName={LABEL}\nIcon=simple-vault\nExec={quoted} %F\n"
        );
        let script = format!("#!/bin/sh\nexec '{}' \"$@\"\n", program.replace('\'', "'\\''"));
        for (path, text) in files(data).iter().zip([&menu, &script, &script]) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, text)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    }

    fn remove(path: &Path) -> io::Result<()> {
        match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn startup_entry(config: &Path) -> PathBuf {
        config.join("autostart/simple-vault.desktop")
    }

    /// Starts the program hidden when the person logs in. `config` is the folder holding `autostart`.
    pub fn start_at_login(config: &Path, program: Option<&str>) -> io::Result<()> {
        let path = startup_entry(config);
        let Some(program) = program else { return remove(&path) };
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=Simple Vault\nComment=Keeps the browser extension working\n\
             Icon=simple-vault\nExec={} --background\nX-GNOME-Autostart-enabled=true\n",
            exec_quoted(program)?
        );
        fs::create_dir_all(config.join("autostart"))?;
        fs::write(path, entry)
    }

    /// A Flatpak would need the background portal: not offered there, like the browser extension.
    pub fn autostart_available() -> bool {
        std::env::var_os("FLATPAK_ID").is_none()
    }

    pub fn autostart(enabled: bool) -> io::Result<()> {
        if !autostart_available() {
            return Err(io::Error::other("starting at login is not available in a Flatpak"));
        }
        let config = dirs::config_dir().ok_or_else(|| io::Error::other("no config folder"))?;
        if !enabled {
            return start_at_login(&config, None);
        }
        let program = program()?;
        start_at_login(&config, Some(program.to_str().ok_or_else(|| io::Error::other("the program path is not valid text"))?))
    }

    fn data() -> io::Result<PathBuf> {
        dirs::data_dir().ok_or_else(|| io::Error::other("no data folder"))
    }

    pub fn status() -> Option<bool> {
        // A Flatpak cannot add menus to the system's file manager.
        if std::env::var_os("FLATPAK_ID").is_some() {
            return None;
        }
        Some(files(&data().ok()?)[0].is_file())
    }

    pub fn set(enabled: bool) -> io::Result<()> {
        let data = data()?;
        if enabled {
            let program = program()?;
            return install(&data, program.to_str().ok_or_else(|| io::Error::other("the program path is not valid text"))?);
        }
        files(&data).iter().try_for_each(|path| remove(path))
    }

    #[cfg(test)]
    mod tests {
        #![allow(clippy::unwrap_used)]
        use super::*;

        #[test]
        fn the_script_passes_files_to_a_program_with_an_awkward_path() {
            let tmp = tempfile::tempdir().unwrap();
            let program = tmp.path().join("it's a $dir/vault");
            fs::create_dir_all(program.parent().unwrap()).unwrap();
            fs::write(&program, "#!/bin/sh\nprintf '[%s]' \"$@\"\n").unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            let data = tmp.path().join("data");
            install(&data, program.to_str().unwrap()).unwrap();
            let script = &files(&data)[1];
            let out = std::process::Command::new(script).args(["a b", "$(false)"]).output().unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), "[a b][$(false)]");
            assert!(fs::read_to_string(&files(&data)[0]).unwrap().contains("it's a \\\\$dir/vault\" %F"));
        }

        #[test]
        fn starts_hidden_at_login_until_turned_off() {
            let tmp = tempfile::tempdir().unwrap();
            start_at_login(tmp.path(), Some("/opt/my $apps/simple-vault")).unwrap();
            let entry = fs::read_to_string(startup_entry(tmp.path())).unwrap();
            assert!(entry.contains("Exec=\"/opt/my \\\\$apps/simple-vault\" --background\n"), "{entry}");
            start_at_login(tmp.path(), None).unwrap();
            assert!(!startup_entry(tmp.path()).exists());
            start_at_login(tmp.path(), None).unwrap();
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::io;

    use simple_vault_core::paths::program;

    use super::{LABEL, reg};

    const KEYS: [&str; 2] = [r"HKCU\Software\Classes\*\shell\SimpleVault", r"HKCU\Software\Classes\Directory\shell\SimpleVault"];

    pub fn status() -> Option<bool> {
        reg(&["query", KEYS[0]]).ok()
    }

    pub fn set(enabled: bool) -> io::Result<()> {
        let program = program()?.display().to_string();
        for key in KEYS {
            let ok = if enabled {
                reg(&["add", key, "/ve", "/d", LABEL, "/f"])?
                    && reg(&["add", key, "/v", "Icon", "/d", &program, "/f"])?
                    && reg(&["add", &format!(r"{key}\command"), "/ve", "/d", &format!("\"{program}\" \"%1\""), "/f"])?
            } else {
                !reg(&["query", key])? || reg(&["delete", key, "/f"])?
            };
            if !ok {
                return Err(io::Error::other("the registry could not be changed"));
            }
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    pub fn status() -> Option<bool> {
        None
    }

    pub fn set(_: bool) -> std::io::Result<()> {
        Err(std::io::Error::other("file-manager menus are not available on this system"))
    }
}

pub use platform::{set, status};

#[cfg(target_os = "linux")]
pub use platform::{autostart, autostart_available};

#[cfg(windows)]
mod login {
    use std::io;

    use simple_vault_core::paths::program;

    use super::reg;

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "Simple Vault";

    pub fn autostart(enabled: bool) -> io::Result<()> {
        let ok = if enabled {
            let command = format!("\"{}\" --background", program()?.display());
            reg(&["add", KEY, "/v", VALUE, "/d", &command, "/f"])?
        } else {
            !reg(&["query", KEY, "/v", VALUE])? || reg(&["delete", KEY, "/v", VALUE, "/f"])?
        };
        if !ok {
            return Err(io::Error::other("the registry could not be changed"));
        }
        Ok(())
    }
}

/// A LaunchAgent that starts the program hidden at login.
#[cfg(any(target_os = "macos", all(test, unix)))]
mod agent {
    use std::fs;
    use std::io;
    use std::path::Path;

    pub fn write(home: &Path, program: Option<&str>) -> io::Result<()> {
        let folder = home.join("Library/LaunchAgents");
        let path = folder.join("dev.simplevault.desktop.plist");
        let Some(program) = program else {
            return match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        };
        let program = program.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <plist version=\"1.0\"><dict>\n\
             <key>Label</key><string>dev.simplevault.desktop</string>\n\
             <key>ProgramArguments</key><array><string>{program}</string><string>--background</string></array>\n\
             <key>RunAtLoad</key><true/>\n\
             </dict></plist>\n"
        );
        fs::create_dir_all(folder)?;
        fs::write(path, plist)
    }

    #[cfg(test)]
    mod tests {
        #![allow(clippy::unwrap_used)]

        #[test]
        fn starts_hidden_at_login_until_turned_off() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("Library/LaunchAgents/dev.simplevault.desktop.plist");
            super::write(tmp.path(), Some("/Apps/A & B.app/Contents/MacOS/simple-vault")).unwrap();
            let plist = std::fs::read_to_string(&path).unwrap();
            assert!(plist.contains("<string>/Apps/A &amp; B.app/Contents/MacOS/simple-vault</string><string>--background</string>"));
            super::write(tmp.path(), None).unwrap();
            super::write(tmp.path(), None).unwrap();
            assert!(!path.exists());
        }
    }
}

#[cfg(target_os = "macos")]
mod login {
    use std::io;

    use simple_vault_core::paths::program;

    pub fn autostart(enabled: bool) -> io::Result<()> {
        let home = dirs::home_dir().ok_or_else(|| io::Error::other("no home folder"))?;
        if !enabled {
            return super::agent::write(&home, None);
        }
        let program = program()?;
        super::agent::write(&home, Some(program.to_str().ok_or_else(|| io::Error::other("the program path is not valid text"))?))
    }
}

#[cfg(not(target_os = "linux"))]
pub use login::autostart;

#[cfg(not(target_os = "linux"))]
pub fn autostart_available() -> bool {
    true
}
