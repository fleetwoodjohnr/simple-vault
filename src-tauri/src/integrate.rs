//! "Encrypt with Simple Vault" in the file manager's context menu, switched on and off from
//! Settings. Linux: KDE service menu and Nautilus/Nemo scripts. Windows: per-user registry keys.
//! macOS would need a signed Finder extension and is not offered.

#[cfg(any(target_os = "linux", windows))]
const LABEL: &str = "Encrypt with Simple Vault";

/// The program the menu should start: the AppImage itself rather than its temporary mount.
#[cfg(any(target_os = "linux", windows))]
fn program() -> std::io::Result<std::path::PathBuf> {
    match std::env::var_os("APPIMAGE") {
        Some(image) => Ok(image.into()),
        None => std::env::current_exe(),
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use super::{LABEL, program};

    fn files(data: &Path) -> [PathBuf; 3] {
        [
            data.join("kio/servicemenus/simple-vault.desktop"),
            data.join("nautilus/scripts").join(LABEL),
            data.join("nemo/scripts").join(LABEL),
        ]
    }

    pub fn install(data: &Path, program: &str) -> io::Result<()> {
        if program.contains(['\n', '\r']) {
            return Err(io::Error::other("the program path cannot be used in a menu entry"));
        }
        // Desktop-entry quoting: backslash-escape inside double quotes; % is doubled.
        let quoted: String = program
            .chars()
            .flat_map(|c| match c {
                '"' | '`' | '$' | '\\' => vec!['\\', '\\', c],
                '%' => vec!['%', '%'],
                c => vec![c],
            })
            .collect();
        let menu = format!(
            "[Desktop Entry]\nType=Service\nMimeType=all/all;\nActions=encrypt;\n\n\
             [Desktop Action encrypt]\nName={LABEL}\nIcon=simple-vault\nExec=\"{quoted}\" %F\n"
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
        for path in files(&data) {
            match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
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
    }
}

#[cfg(windows)]
mod platform {
    use std::io;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    use super::{LABEL, program};

    const KEYS: [&str; 2] = [r"HKCU\Software\Classes\*\shell\SimpleVault", r"HKCU\Software\Classes\Directory\shell\SimpleVault"];

    fn reg(args: &[&str]) -> io::Result<bool> {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Ok(Command::new("reg").args(args).creation_flags(CREATE_NO_WINDOW).output()?.status.success())
    }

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
