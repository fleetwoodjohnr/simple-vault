//! Application directories and atomic, owner-only file writes (pattern from Simple Budget).
//!
//! | dir    | Linux default           | holds                                              |
//! |--------|-------------------------|----------------------------------------------------|
//! | config | ~/.config/simple-vault  | app.json: theme and known vault paths, no secrets  |
//! | data   | ~/.local/share/simple-vault | vaults created in the default location          |
//!
//! A file named `simple-vault.portable` next to the program (or the AppImage) keeps both inside
//! a `simple-vault-data` folder there instead.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const APP: &str = "simple-vault";

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config: PathBuf,
    pub data: PathBuf,
    pub portable: bool,
}

/// This program's file: for an AppImage, the image itself rather than its temporary mount.
pub fn program() -> io::Result<PathBuf> {
    Ok(choose_program(std::env::current_exe()?, std::env::var_os("APPDIR"), std::env::var_os("APPIMAGE")))
}

/// `APPIMAGE` counts only when this program runs from that image's mount (`APPDIR`): another
/// AppImage that started this program leaves its own behind, and it is not this program.
fn choose_program(exe: PathBuf, appdir: Option<std::ffi::OsString>, appimage: Option<std::ffi::OsString>) -> PathBuf {
    match (appdir, appimage) {
        (Some(dir), Some(image)) if exe.starts_with(&dir) => image.into(),
        _ => exe,
    }
}

impl AppPaths {
    pub fn from_env() -> io::Result<Self> {
        if let Some(root) = std::env::var_os("SIMPLE_VAULT_HOME") {
            let root = Path::new(&root);
            if !root.is_absolute() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "SIMPLE_VAULT_HOME must be absolute"));
            }
            return Ok(Self::under(root));
        }
        // An AppImage runs from a temporary mount; the marker sits next to the image itself.
        let program = program().ok();
        if let Some(dir) = program.as_deref().and_then(Path::parent)
            && dir.join("simple-vault.portable").is_file()
        {
            return Ok(Self { portable: true, ..Self::under(&dir.join("simple-vault-data")) });
        }
        let need = |d: Option<PathBuf>, what: &str| {
            d.map(|d| d.join(APP)).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("cannot determine the {what} directory")))
        };
        Ok(Self { config: need(dirs::config_dir(), "config")?, data: need(dirs::data_dir(), "data")?, portable: false })
    }

    /// All directories under one root, for tests and portable mode.
    pub fn under(root: &Path) -> Self {
        Self { config: root.join("config"), data: root.join("data"), portable: false }
    }

    pub fn ensure(&self) -> io::Result<()> {
        private_dir(&self.config)?;
        private_dir(&self.data)
    }
}

/// Creates `dir` (and parents) and makes it 0700. Refuses a symlink or a directory owned by
/// another user, so a pre-planted path can't redirect our files.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() {
            return Err(io::Error::other(format!("{} is not a directory", dir.display())));
        }
        if meta.uid() != rustix::process::getuid().as_raw() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is owned by another user", dir.display())));
        }
        if meta.mode() & 0o777 != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Creates a new 0600 file. Fails if the path exists, so a planted link is never followed.
pub fn create_new_private(path: &Path) -> io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
}

/// A file being written under a temporary name. It replaces `target` only on [`commit`]; if
/// dropped first (error, cancellation, panic) it is removed.
///
/// [`commit`]: AtomicFile::commit
pub struct AtomicFile {
    tmp: PathBuf,
    target: PathBuf,
    file: Option<File>,
}

impl AtomicFile {
    pub fn new(target: &Path) -> io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = target.parent().ok_or_else(|| io::Error::other("path has no parent"))?;
        let name = target.file_name().ok_or_else(|| io::Error::other("path has no file name"))?;
        let tmp = dir.join(format!(
            ".{}.tmp-{}-{}",
            name.to_string_lossy().chars().take(80).collect::<String>(),
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let file = create_new_private(&tmp)?;
        Ok(Self { tmp, target: target.to_path_buf(), file: Some(file) })
    }

    /// Where the content is until [`Self::commit`].
    pub fn path(&self) -> &Path {
        &self.tmp
    }

    pub fn file(&mut self) -> &mut File {
        self.file.as_mut().expect("file is present until commit")
    }

    /// Flushes to disk and renames over the target.
    pub fn commit(mut self) -> io::Result<()> {
        if let Some(f) = self.file.take() {
            f.sync_all()?;
        }
        fs::rename(&self.tmp, &self.target)?;
        sync_parent(&self.target);
        Ok(())
    }
}

impl Drop for AtomicFile {
    fn drop(&mut self) {
        self.file = None;
        let _ = fs::remove_file(&self.tmp);
    }
}

/// Makes a rename durable. Best effort: not every filesystem can sync a directory.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent()
        && let Ok(d) = File::open(dir)
    {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Atomically replaces `path` with `bytes`. A crash leaves either the old or the new contents.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = AtomicFile::new(path)?;
    f.file().write_all(bytes)?;
    f.commit()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn dirs_and_files_are_private_and_abandoned_writes_vanish() {
        let root = tempfile::tempdir().unwrap();
        let paths = AppPaths::under(root.path());
        paths.ensure().unwrap();
        assert_eq!(mode(&paths.data), 0o700);
        let f = paths.data.join("x");
        write_private(&f, b"one").unwrap();
        write_private(&f, b"two").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(mode(&f), 0o600);
        let mut half = AtomicFile::new(&f).unwrap();
        half.file().write_all(b"torn").unwrap();
        drop(half);
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(fs::read_dir(&paths.data).unwrap().count(), 1);
    }

    #[test]
    fn an_appimage_counts_only_when_this_program_runs_from_it() {
        let image = || Some("/home/me/Simple-Vault.AppImage".into());
        let mounted = PathBuf::from("/tmp/.mount_SimpleV/usr/bin/simple-vault");
        assert_eq!(
            choose_program(mounted.clone(), Some("/tmp/.mount_SimpleV".into()), image()),
            PathBuf::from("/home/me/Simple-Vault.AppImage")
        );
        // Started by another AppImage, whose variables it inherited.
        let installed = PathBuf::from("/usr/bin/simple-vault");
        assert_eq!(choose_program(installed.clone(), Some("/tmp/.mount_SimpleC".into()), image()), installed);
        assert_eq!(choose_program(installed.clone(), None, image()), installed);
        assert_eq!(choose_program(mounted.clone(), None, None), mounted);
    }
}
