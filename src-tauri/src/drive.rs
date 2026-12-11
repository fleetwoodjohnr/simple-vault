//! A vault's files as a read-only drive (Linux, FUSE). The drive reads from a snapshot taken
//! when it was opened; closing it empties the snapshot first, so locking never waits for a
//! program that still has a file open. Reads do not count as activity.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use simple_vault_core::drive::Tree;
use simple_vault_shell::{CmdError, CmdResult, locked};

#[cfg(target_os = "linux")]
use linux::Drive;
#[cfg(not(target_os = "linux"))]
use none::Drive;

#[derive(Default)]
pub struct Drives(Mutex<HashMap<String, Drive>>);

/// Clears drives a crashed run left behind.
pub fn sweep(root: &Path) {
    #[cfg(target_os = "linux")]
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        linux::clear_dead(&entry.path());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = root;
}

/// Whether this computer can mount drives at all.
pub fn available() -> bool {
    cfg!(target_os = "linux")
        && std::env::var_os("FLATPAK_ID").is_none()
        && Path::new("/dev/fuse").exists()
        && std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("fusermount3").is_file()))
}

impl Drives {
    pub fn path(&self, id: &str) -> Option<PathBuf> {
        locked(&self.0).get(id).map(|d| d.path.clone())
    }

    /// Mounts under `root`. `snapshot` runs while the list of drives is held, so a lock that
    /// arrives meanwhile closes this drive too.
    pub fn open(&self, id: &str, root: &Path, name: &str, snapshot: impl FnOnce() -> CmdResult<Tree>) -> CmdResult<PathBuf> {
        let mut drives = locked(&self.0);
        if let Some(drive) = drives.get(id) {
            return Ok(drive.path.clone());
        }
        let drive =
            Drive::mount(snapshot()?, root, name).map_err(|e| CmdError::new("io", format!("the drive could not be opened: {e}")))?;
        let path = drive.path.clone();
        drives.insert(id.to_string(), drive);
        Ok(path)
    }

    /// Closes the drives of these vaults, or all of them.
    pub fn close(&self, ids: Option<&[String]>) {
        let closing: Vec<Drive> = {
            let mut drives = locked(&self.0);
            let wanted: Vec<String> = drives.keys().filter(|k| ids.is_none_or(|ids| ids.contains(k))).cloned().collect();
            wanted.iter().filter_map(|k| drives.remove(k)).collect()
        };
        closing.into_iter().for_each(Drive::eject);
    }
}

#[cfg(not(target_os = "linux"))]
mod none {
    use super::*;

    pub struct Drive {
        pub path: PathBuf,
    }

    impl Drive {
        pub fn mount(_: Tree, _: &Path, _: &str) -> std::io::Result<Drive> {
            Err(std::io::Error::other("drives are only available on Linux"))
        }
        pub fn eject(self) {}
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Seek, SeekFrom};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, UNIX_EPOCH};

    use fuser::{
        BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, LockOwner,
        MountOption, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, Request,
    };
    use simple_vault_core::crypto::SealedReader;
    use simple_vault_core::drive::{Entry, Tree};
    use simple_vault_shell::locked;

    /// How long the kernel may reuse a name or size before asking again.
    const TTL: Duration = Duration::from_secs(1);
    const ENOTCONN: i32 = 107;

    struct Contents {
        tree: Tree,
        open: HashMap<u64, SealedReader<File>>,
        /// Files whose contents the kernel may have cached.
        cached: HashSet<u64>,
    }

    /// `None` once the drive is closed: every key and decrypted block is gone.
    type Shared = Arc<Mutex<Option<Contents>>>;

    // ponytail: one lock for all reads; per-file locks if several programs read large files at once
    struct Fs {
        shared: Shared,
        next: AtomicU64,
        uid: u32,
        gid: u32,
    }

    pub struct Drive {
        shared: Shared,
        session: BackgroundSession,
        pub path: PathBuf,
    }

    /// Detaches a drive whose program has gone without unmounting it.
    pub fn clear_dead(path: &Path) {
        if fs::metadata(path).is_err_and(|e| e.raw_os_error() == Some(ENOTCONN)) {
            let _ = std::process::Command::new("fusermount3").args(["-u", "-q", "-z", "--"]).arg(path).status();
            let _ = fs::remove_dir(path);
        }
    }

    /// An empty, owner-only folder to mount on.
    fn mount_point(root: &Path, name: &str) -> io::Result<PathBuf> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(root)?;
        let name = simple_vault_core::safe::name(name).unwrap_or("vault");
        for n in 1..100 {
            let path = root.join(if n == 1 { name.to_string() } else { format!("{name} ({n})") });
            clear_dead(&path);
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(path),
                // Left over and empty is fine to use; anything else belongs to someone.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if fs::remove_dir(&path).is_ok() {
                        fs::DirBuilder::new().mode(0o700).create(&path)?;
                        return Ok(path);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no free folder to mount on"))
    }

    impl Drive {
        pub fn mount(tree: Tree, root: &Path, name: &str) -> io::Result<Drive> {
            let path = mount_point(root, name)?;
            let owner = fs::metadata(&path)?;
            let shared: Shared = Arc::new(Mutex::new(Some(Contents { tree, open: HashMap::new(), cached: HashSet::new() })));
            let filesystem = Fs { shared: shared.clone(), next: AtomicU64::new(1), uid: owner.uid(), gid: owner.gid() };
            let mut config = Config::default();
            // Only this user (the default), nothing executable, nothing writable.
            config.mount_options = vec![
                MountOption::RO,
                MountOption::NoSuid,
                MountOption::NoDev,
                MountOption::NoExec,
                MountOption::NoAtime,
                MountOption::DefaultPermissions,
                MountOption::FSName("simplevault".into()),
            ];
            let session = fuser::spawn_mount(filesystem, &path, &config).inspect_err(|_| {
                let _ = fs::remove_dir(&path);
            })?;
            Ok(Drive { shared, session, path })
        }

        /// Forgets the contents, then detaches. Programs with a file open get errors.
        pub fn eject(self) {
            let Drive { shared, session, path } = self;
            let cached = locked(&shared).take().map(|c| c.cached).unwrap_or_default();
            let kernel = session.notifier();
            let (done, wait) = mpsc::channel();
            std::thread::spawn(move || {
                // A program holding a file would otherwise go on reading it from the kernel's
                // cache, or through its mapping.
                for number in cached {
                    let _ = kernel.inval_inode(INodeNo(number), 0, 0);
                }
                // Waits several seconds if a program still holds a file; the drive is already
                // detached by then.
                let _ = session.umount_and_join();
                let _ = fs::remove_dir(path);
                let _ = done.send(());
            });
            let _ = wait.recv_timeout(Duration::from_secs(1));
        }
    }

    impl Fs {
        fn attr(&self, number: u64, entry: &Entry) -> FileAttr {
            let time = UNIX_EPOCH + Duration::from_millis(entry.modified.max(0) as u64);
            let dir = entry.is_dir();
            FileAttr {
                ino: INodeNo(number),
                size: entry.size,
                blocks: entry.size.div_ceil(512),
                atime: time,
                mtime: time,
                ctime: time,
                crtime: time,
                kind: if dir { FileType::Directory } else { FileType::RegularFile },
                perm: if dir { 0o500 } else { 0o400 },
                nlink: if dir { 2 } else { 1 },
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                blksize: 65536,
                flags: 0,
            }
        }

        fn with<T>(&self, f: impl FnOnce(&mut Contents) -> Result<T, Errno>) -> Result<T, Errno> {
            f(locked(&self.shared).as_mut().ok_or(Errno::EIO)?)
        }
    }

    impl Filesystem for Fs {
        fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
            let found = self.with(|c| {
                let number = *name.to_str().and_then(|n| c.tree.get(parent.0)?.children.get(n)).ok_or(Errno::ENOENT)?;
                Ok(self.attr(number, c.tree.get(number).ok_or(Errno::ENOENT)?))
            });
            match found {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
                Err(e) => reply.error(e),
            }
        }

        fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
            match self.with(|c| Ok(self.attr(ino.0, c.tree.get(ino.0).ok_or(Errno::ENOENT)?))) {
                Ok(attr) => reply.attr(&TTL, &attr),
                Err(e) => reply.error(e),
            }
        }

        fn readdir(&self, _: &Request, ino: INodeNo, _: FileHandle, offset: u64, mut reply: ReplyDirectory) {
            let listed = self.with(|c| {
                let folder = c.tree.get(ino.0).filter(|e| e.is_dir()).ok_or(Errno::ENOTDIR)?;
                let dots = [(ino.0, ".", true), (folder.parent, "..", true)];
                let children = folder.children.iter().map(|(name, n)| (*n, name.as_str(), c.tree.get(*n).is_some_and(Entry::is_dir)));
                for (at, (number, name, dir)) in dots.into_iter().chain(children).enumerate().skip(offset as usize) {
                    let kind = if dir { FileType::Directory } else { FileType::RegularFile };
                    if reply.add(INodeNo(number), at as u64 + 1, kind, name) {
                        break;
                    }
                }
                Ok(())
            });
            match listed {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        }

        fn open(&self, _: &Request, ino: INodeNo, _: OpenFlags, _: bool, reply: ReplyOpen) {
            let handle = self.next.fetch_add(1, Ordering::Relaxed);
            let opened = self.with(|c| {
                let reader = c.tree.open(ino.0).map_err(|_| Errno::EIO)?;
                c.open.insert(handle, reader);
                c.cached.insert(ino.0);
                Ok(())
            });
            match opened {
                Ok(()) => reply.opened(FileHandle(handle), FopenFlags::empty()),
                Err(e) => reply.error(e),
            }
        }

        fn read(
            &self,
            _: &Request,
            _: INodeNo,
            fh: FileHandle,
            offset: u64,
            size: u32,
            _: OpenFlags,
            _: Option<LockOwner>,
            reply: ReplyData,
        ) {
            let read = self.with(|c| {
                let file = c.open.get_mut(&fh.0).ok_or(Errno::EIO)?;
                file.seek(SeekFrom::Start(offset)).map_err(|_| Errno::EIO)?;
                // The kernel takes a short answer to mean the end of the file.
                let mut data = simple_vault_core::Zeroizing::new(Vec::with_capacity(size as usize));
                file.take(u64::from(size)).read_to_end(&mut data).map_err(|_| Errno::EIO)?;
                Ok(data)
            });
            match read {
                Ok(data) => reply.data(&data),
                Err(e) => reply.error(e),
            }
        }

        fn release(&self, _: &Request, _: INodeNo, fh: FileHandle, _: OpenFlags, _: Option<LockOwner>, _: bool, reply: ReplyEmpty) {
            let _ = self.with(|c| {
                c.open.remove(&fh.0);
                Ok(())
            });
            reply.ok();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::io::{Read, Seek};

    use simple_vault_core::crypto::{Cipher, Profile};
    use simple_vault_core::files::{self, OnConflict};
    use simple_vault_core::vault::{CreateOptions, Vault};

    use super::*;

    #[test]
    fn reads_the_files_refuses_writes_and_closes_under_an_open_file() {
        if !available() {
            eprintln!("skipped: no FUSE on this computer");
            return;
        }
        // As in release builds: mounting must work from a process nothing may attach to.
        simple_vault_platform::harden_process();
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("note.txt");
        let text = "line of plain text\n".repeat(20_000);
        fs::write(&source, &text).unwrap();
        let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
        let (mut vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
        files::import(&mut vault, &[source], None, OnConflict::KeepBoth, &mut |_| true).unwrap();

        let drives = Drives::default();
        let path = drives.open("v", &tmp.path().join("drives"), "Test", || Ok(Tree::snapshot(&vault))).unwrap();
        assert_eq!(fs::read_to_string(path.join("note.txt")).unwrap(), text);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
        assert!(fs::write(path.join("new.txt"), "x").is_err());

        // Read it all first, so that the kernel has the contents cached.
        let mut held = fs::File::open(path.join("note.txt")).unwrap();
        let mut seen = String::new();
        held.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, text);
        drives.close(None);
        assert!(drives.path("v").is_none());
        // Detached: the name is gone, and the file still held cannot be read any further.
        assert!(!path.join("note.txt").exists());
        // A short read is the one the kernel's cache would answer.
        held.rewind().unwrap();
        let mut again = [0u8; 19];
        let result = held.read(&mut again);
        assert!(result.is_err(), "read after closing: {result:?} {again:?}");
    }
}
