//! A vault's files as a drive (Linux, FUSE), read-only unless asked otherwise. The drive reads
//! from a snapshot taken when it was opened; closing it empties the snapshot first, so locking
//! never waits for a program that still has a file open. Nothing done on a drive counts as
//! activity.
//!
//! A file being written is held in memory only, and stored as a new version when the program
//! closes it. Locking discards what has not been stored yet.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use simple_vault_core::drive::Tree;
use simple_vault_core::vault::Vault;
use simple_vault_shell::{CmdError, CmdResult, locked};

#[cfg(target_os = "linux")]
use linux::Drive;
#[cfg(not(target_os = "linux"))]
use none::Drive;

/// Runs one change on the vault, refusing rather than waiting if it is busy. Having it makes a
/// drive writable.
pub type Access = Box<dyn Fn(&mut dyn FnMut(&mut Vault) -> simple_vault_core::Result<()>) -> CmdResult<()> + Send + Sync>;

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

    /// Whether a program is still writing something that closing would lose.
    pub fn unsaved(&self, id: &str) -> bool {
        locked(&self.0).get(id).is_some_and(Drive::unsaved)
    }

    /// Mounts under `root`. `snapshot` runs while the list of drives is held, so a lock that
    /// arrives meanwhile closes this drive too.
    pub fn open(
        &self,
        id: &str,
        root: &Path,
        name: &str,
        access: Option<Access>,
        snapshot: impl FnOnce() -> CmdResult<Tree>,
    ) -> CmdResult<PathBuf> {
        let mut drives = locked(&self.0);
        if let Some(drive) = drives.get(id) {
            return Ok(drive.path.clone());
        }
        let drive = Drive::mount(snapshot()?, root, name, access)
            .map_err(|e| CmdError::new("io", format!("the drive could not be opened: {e}")))?;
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
        pub fn mount(_: Tree, _: &Path, _: &str, _: Option<Access>) -> std::io::Result<Drive> {
            Err(std::io::Error::other("drives are only available on Linux"))
        }
        pub fn eject(self) {}
        pub fn unsaved(&self) -> bool {
            false
        }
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
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use fuser::{
        BackgroundSession, BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
        LockOwner, MountOption, OpenAccMode, OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
        ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow, WriteFlags,
    };
    use simple_vault_core::Zeroizing;
    use simple_vault_core::crypto::SealedReader;
    use simple_vault_core::drive::{Entry, Tree};
    use simple_vault_core::vault::Vault;
    use simple_vault_shell::locked;

    use super::Access;

    /// How long the kernel may reuse a name or size before asking again.
    const TTL: Duration = Duration::from_secs(1);
    const ENOTCONN: i32 = 107;
    /// The largest file that can be written, as it is held in memory; twice this for all at once.
    const MAX_WRITTEN: usize = if cfg!(test) { 1 << 20 } else { 256 << 20 };

    struct Handle {
        number: u64,
        /// Opened when first read, and not used while the file is being written.
        reader: Option<SealedReader<File>>,
        writing: bool,
    }

    /// A file being written.
    #[derive(Default)]
    struct Spool {
        data: Zeroizing<Vec<u8>>,
        writers: u32,
        /// Differs from what is stored.
        dirty: bool,
        /// Has been written to, not only emptied on opening.
        written: bool,
        /// Deleted or replaced while open: nothing more is stored.
        gone: bool,
    }

    impl Spool {
        /// `Vec::resize` alone would leave unwiped copies behind as it grows.
        fn resize(&mut self, len: usize) {
            if len > self.data.capacity() {
                let mut next = Zeroizing::new(Vec::with_capacity(len.next_power_of_two()));
                next.extend_from_slice(&self.data);
                self.data = next;
            }
            self.data.resize(len, 0);
        }
    }

    struct Contents {
        tree: Tree,
        open: HashMap<u64, Handle>,
        spools: HashMap<u64, Spool>,
        /// Files whose contents the kernel may have cached.
        cached: HashSet<u64>,
    }

    /// `None` once the drive is closed: every key and decrypted block is gone.
    type Shared = Arc<Mutex<Option<Contents>>>;

    // ponytail: one lock for all reads; per-file locks if several programs read large files at once
    struct Fs {
        shared: Shared,
        access: Option<Access>,
        /// Handles open for writing; outlives the contents, so a lock can be told apart on close.
        writing: Mutex<HashSet<u64>>,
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
        pub fn unsaved(&self) -> bool {
            locked(&self.shared).as_ref().is_some_and(|c| c.spools.values().any(|s| !s.gone && (s.dirty || s.writers > 0)))
        }

        pub fn mount(tree: Tree, root: &Path, name: &str, access: Option<Access>) -> io::Result<Drive> {
            let path = mount_point(root, name)?;
            let owner = fs::metadata(&path)?;
            let shared: Shared =
                Arc::new(Mutex::new(Some(Contents { tree, open: HashMap::new(), spools: HashMap::new(), cached: HashSet::new() })));
            let writable = access.is_some();
            let filesystem = Fs {
                shared: shared.clone(),
                access,
                writing: Mutex::default(),
                next: AtomicU64::new(1),
                uid: owner.uid(),
                gid: owner.gid(),
            };
            let mut config = Config::default();
            // Only this user (the default), and nothing executable.
            config.mount_options = vec![
                if writable { MountOption::RW } else { MountOption::RO },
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
        fn attr(&self, c: &Contents, number: u64) -> Result<FileAttr, Errno> {
            let entry = c.tree.get(number).ok_or(Errno::ENOENT)?;
            let size = c.spools.get(&number).map_or(entry.size, |s| s.data.len() as u64);
            let time = UNIX_EPOCH + Duration::from_millis(entry.modified.max(0) as u64);
            let dir = entry.is_dir();
            let owner_write = if self.access.is_some() { 0o200 } else { 0 };
            Ok(FileAttr {
                ino: INodeNo(number),
                size,
                blocks: size.div_ceil(512),
                atime: time,
                mtime: time,
                ctime: time,
                crtime: time,
                kind: if dir { FileType::Directory } else { FileType::RegularFile },
                perm: if dir { 0o500 | owner_write } else { 0o400 | owner_write },
                nlink: if dir { 2 } else { 1 },
                uid: self.uid,
                gid: self.gid,
                rdev: 0,
                blksize: 65536,
                flags: 0,
            })
        }

        fn with<T>(&self, f: impl FnOnce(&mut Contents) -> Result<T, Errno>) -> Result<T, Errno> {
            f(locked(&self.shared).as_mut().ok_or(Errno::EIO)?)
        }

        /// One change to the vault.
        fn change<T>(&self, f: impl FnOnce(&mut Vault) -> simple_vault_core::Result<T>) -> Result<T, Errno> {
            let access = self.access.as_ref().ok_or(Errno::EROFS)?;
            let (mut f, mut out) = (Some(f), None);
            access(&mut |vault| {
                if let Some(f) = f.take() {
                    out = Some(f(vault)?);
                }
                Ok(())
            })
            .map_err(|e| if e.code == "busy" { Errno::EBUSY } else { Errno::EIO })?;
            out.ok_or(Errno::EIO)
        }

        /// Stores a written file as its newest version.
        fn commit(&self, c: &mut Contents, number: u64) -> Result<(), Errno> {
            let Contents { tree, spools, .. } = c;
            let Some(spool) = spools.get_mut(&number).filter(|s| s.dirty && !s.gone) else { return Ok(()) };
            self.change(|vault| tree.save(vault, number, &spool.data))?;
            spool.dirty = false;
            Ok(())
        }

        /// The spool for a file, filled with its current contents.
        fn spool<'a>(&self, c: &'a mut Contents, number: u64) -> Result<&'a mut Spool, Errno> {
            if self.access.is_none() {
                return Err(Errno::EROFS);
            }
            if !c.spools.contains_key(&number) {
                let size = c.tree.get(number).ok_or(Errno::ENOENT)?.size;
                if size > MAX_WRITTEN as u64 {
                    return Err(Errno::EFBIG);
                }
                let mut spool = Spool { data: Zeroizing::new(Vec::with_capacity(size as usize)), ..Default::default() };
                c.tree.open(number).map_err(|_| Errno::EIO)?.read_to_end(&mut spool.data).map_err(|_| Errno::EIO)?;
                c.spools.insert(number, spool);
            }
            c.spools.get_mut(&number).ok_or(Errno::EIO)
        }

        /// Sets a spool's length, within what may be held in memory.
        fn grow(c: &mut Contents, number: u64, len: u64) -> Result<&mut Spool, Errno> {
            let len = usize::try_from(len).ok().filter(|l| *l <= MAX_WRITTEN).ok_or(Errno::EFBIG)?;
            let others: usize = c.spools.iter().filter(|(n, _)| **n != number).map(|(_, s)| s.data.len()).sum();
            if others + len > 2 * MAX_WRITTEN {
                return Err(Errno::ENOSPC);
            }
            let spool = c.spools.get_mut(&number).ok_or(Errno::EIO)?;
            spool.resize(len);
            Ok(spool)
        }

        fn name<'a>(&self, name: &'a OsStr) -> Result<&'a str, Errno> {
            name.to_str().filter(|n| simple_vault_core::safe::name(n).is_ok()).ok_or(Errno::EINVAL)
        }

        fn child(c: &Contents, parent: u64, name: &str) -> Option<u64> {
            c.tree.get(parent)?.children.get(name).copied()
        }

        fn new_entry(&self, parent: u64, name: &OsStr, folder: bool, handle: Option<u64>) -> Result<FileAttr, Errno> {
            let name = self.name(name)?;
            self.with(|c| {
                if self.access.is_none() {
                    return Err(Errno::EROFS);
                }
                if c.tree.name_taken(parent, name, None) {
                    return Err(Errno::EEXIST);
                }
                let tree = &mut c.tree;
                let number = self.change(|vault| tree.create(vault, parent, name, folder))?;
                if let Some(handle) = handle {
                    c.spools.insert(number, Spool { writers: 1, ..Default::default() });
                    c.open.insert(handle, Handle { number, reader: None, writing: true });
                    locked(&self.writing).insert(handle);
                    c.cached.insert(number);
                }
                self.attr(c, number)
            })
        }

        fn delete(&self, parent: u64, name: &OsStr, folder: bool) -> Result<(), Errno> {
            let name = self.name(name)?;
            self.with(|c| {
                if self.access.is_none() {
                    return Err(Errno::EROFS);
                }
                let number = Self::child(c, parent, name).ok_or(Errno::ENOENT)?;
                let entry = c.tree.get(number).ok_or(Errno::ENOENT)?;
                match (folder, entry.is_dir()) {
                    (true, false) => return Err(Errno::ENOTDIR),
                    (false, true) => return Err(Errno::EISDIR),
                    _ if !entry.children.is_empty() => return Err(Errno::ENOTEMPTY),
                    _ => {}
                }
                let tree = &mut c.tree;
                self.change(|vault| tree.remove(vault, parent, name))?;
                if let Some(spool) = c.spools.get_mut(&number) {
                    spool.gone = true;
                }
                Ok(())
            })
        }
    }

    impl Filesystem for Fs {
        fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
            let found = self.with(|c| {
                let number = name.to_str().and_then(|n| Self::child(c, parent.0, n)).ok_or(Errno::ENOENT)?;
                self.attr(c, number)
            });
            match found {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
                Err(e) => reply.error(e),
            }
        }

        fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
            match self.with(|c| self.attr(c, ino.0)) {
                Ok(attr) => reply.attr(&TTL, &attr),
                Err(e) => reply.error(e),
            }
        }

        /// Only the length can be changed; times and permissions are accepted and ignored, as
        /// programs set them when saving.
        fn setattr(
            &self,
            _: &Request,
            ino: INodeNo,
            _: Option<u32>,
            _: Option<u32>,
            _: Option<u32>,
            size: Option<u64>,
            _: Option<TimeOrNow>,
            _: Option<TimeOrNow>,
            _: Option<SystemTime>,
            _: Option<FileHandle>,
            _: Option<SystemTime>,
            _: Option<SystemTime>,
            _: Option<SystemTime>,
            _: Option<BsdFileFlags>,
            _: bool,
            reply: ReplyAttr,
        ) {
            let changed = self.with(|c| {
                if let Some(size) = size {
                    self.spool(c, ino.0)?;
                    let spool = Self::grow(c, ino.0, size)?;
                    spool.dirty = true;
                    // Nothing has it open, so there will be no later moment to store it.
                    if spool.writers == 0 {
                        self.commit(c, ino.0)?;
                        c.spools.remove(&ino.0);
                    }
                }
                self.attr(c, ino.0)
            });
            match changed {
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

        fn open(&self, _: &Request, ino: INodeNo, flags: OpenFlags, _: bool, reply: ReplyOpen) {
            let handle = self.next.fetch_add(1, Ordering::Relaxed);
            let writing = flags.acc_mode() != OpenAccMode::O_RDONLY;
            let opened = self.with(|c| {
                let mut reader = None;
                if writing {
                    self.spool(c, ino.0)?.writers += 1;
                } else if !c.spools.contains_key(&ino.0) {
                    reader = Some(c.tree.open(ino.0).map_err(|_| Errno::EIO)?);
                }
                c.open.insert(handle, Handle { number: ino.0, reader, writing });
                if writing {
                    locked(&self.writing).insert(handle);
                }
                c.cached.insert(ino.0);
                Ok(())
            });
            match opened {
                Ok(()) => reply.opened(FileHandle(handle), FopenFlags::empty()),
                Err(e) => reply.error(e),
            }
        }

        fn create(&self, _: &Request, parent: INodeNo, name: &OsStr, _: u32, _: u32, _: i32, _: bool, _: Owner, reply: ReplyCreate) {
            let handle = self.next.fetch_add(1, Ordering::Relaxed);
            match self.new_entry(parent.0, name, false, Some(handle)) {
                Ok(attr) => reply.created(&TTL, &attr, Generation(0), FileHandle(handle), FopenFlags::empty()),
                Err(e) => reply.error(e),
            }
        }

        fn mkdir(&self, _: &Request, parent: INodeNo, name: &OsStr, _: u32, _: u32, _: Owner, reply: ReplyEntry) {
            match self.new_entry(parent.0, name, true, None) {
                Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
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
                let Contents { tree, open, spools, .. } = c;
                let handle = open.get_mut(&fh.0).ok_or(Errno::EIO)?;
                if let Some(spool) = spools.get(&handle.number) {
                    let from = offset.min(spool.data.len() as u64) as usize;
                    let to = (from + size as usize).min(spool.data.len());
                    return Ok(Zeroizing::new(spool.data[from..to].to_vec()));
                }
                if handle.reader.is_none() {
                    handle.reader = Some(tree.open(handle.number).map_err(|_| Errno::EIO)?);
                }
                let file = handle.reader.as_mut().ok_or(Errno::EIO)?;
                file.seek(SeekFrom::Start(offset)).map_err(|_| Errno::EIO)?;
                // The kernel takes a short answer to mean the end of the file.
                let mut data = Zeroizing::new(Vec::with_capacity(size as usize));
                file.take(u64::from(size)).read_to_end(&mut data).map_err(|_| Errno::EIO)?;
                Ok(data)
            });
            match read {
                Ok(data) => reply.data(&data),
                Err(e) => reply.error(e),
            }
        }

        fn write(
            &self,
            _: &Request,
            _: INodeNo,
            fh: FileHandle,
            offset: u64,
            data: &[u8],
            _: WriteFlags,
            _: OpenFlags,
            _: Option<LockOwner>,
            reply: ReplyWrite,
        ) {
            let written = self.with(|c| {
                let number = c.open.get(&fh.0).filter(|h| h.writing).ok_or(Errno::EIO)?.number;
                let end = offset.checked_add(data.len() as u64).ok_or(Errno::EFBIG)?;
                let current = c.spools.get(&number).ok_or(Errno::EIO)?.data.len() as u64;
                let spool = Self::grow(c, number, end.max(current))?;
                spool.data[offset as usize..end as usize].copy_from_slice(data);
                (spool.dirty, spool.written) = (true, true);
                Ok(data.len() as u32)
            });
            match written {
                Ok(n) => reply.written(n),
                Err(e) => reply.error(e),
            }
        }

        /// Called when a program closes the file, which is where it learns that saving failed.
        /// A file only emptied so far is left for `release`: a shell closes one copy of it
        /// before writing anything.
        fn flush(&self, _: &Request, ino: INodeNo, fh: FileHandle, _: LockOwner, reply: ReplyEmpty) {
            // Closing a file that was only read must not fail, drive or no drive.
            if !locked(&self.writing).contains(&fh.0) {
                return reply.ok();
            }
            let flushed = self.with(|c| if c.spools.get(&ino.0).is_some_and(|s| s.written) { self.commit(c, ino.0) } else { Ok(()) });
            match flushed {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        }

        fn fsync(&self, _: &Request, ino: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
            match self.with(|c| self.commit(c, ino.0)) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        }

        fn release(&self, _: &Request, _: INodeNo, fh: FileHandle, _: OpenFlags, _: Option<LockOwner>, _: bool, reply: ReplyEmpty) {
            locked(&self.writing).remove(&fh.0);
            let _ = self.with(|c| {
                let Some(handle) = c.open.remove(&fh.0).filter(|h| h.writing) else { return Ok(()) };
                let Some(spool) = c.spools.get_mut(&handle.number) else { return Ok(()) };
                spool.writers = spool.writers.saturating_sub(1);
                // A file that could not be stored stays, so closing the drive warns about it.
                if spool.writers == 0 && self.commit(c, handle.number).is_ok() {
                    c.spools.remove(&handle.number);
                }
                Ok(())
            });
            reply.ok();
        }

        fn unlink(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            match self.delete(parent.0, name, false) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        }

        fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
            match self.delete(parent.0, name, true) {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        }

        fn rename(
            &self,
            _: &Request,
            parent: INodeNo,
            name: &OsStr,
            new_parent: INodeNo,
            new_name: &OsStr,
            flags: RenameFlags,
            _: Option<Owner>,
            reply: ReplyEmpty,
        ) {
            let renamed = self.name(name).and_then(|name| {
                let new_name = self.name(new_name)?;
                self.with(|c| {
                    if self.access.is_none() {
                        return Err(Errno::EROFS);
                    }
                    if flags.intersects(!RenameFlags::RENAME_NOREPLACE) {
                        return Err(Errno::EINVAL);
                    }
                    let number = Self::child(c, parent.0, name).ok_or(Errno::ENOENT)?;
                    let target = Self::child(c, new_parent.0, new_name);
                    if target.is_some() && flags.contains(RenameFlags::RENAME_NOREPLACE) {
                        return Err(Errno::EEXIST);
                    }
                    if target.is_none() && c.tree.name_taken(new_parent.0, new_name, Some(number)) {
                        return Err(Errno::EEXIST);
                    }
                    // What has been written so far moves with the file.
                    self.commit(c, number)?;
                    let tree = &mut c.tree;
                    self.change(|vault| tree.rename(vault, parent.0, name, new_parent.0, new_name))?;
                    if let Some(spool) = target.filter(|t| *t != number).and_then(|t| c.spools.get_mut(&t)) {
                        spool.gone = true;
                    }
                    Ok(())
                })
            });
            match renamed {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        }

        /// Plenty of room: the limits that matter are checked when writing.
        fn statfs(&self, _: &Request, _: INodeNo, reply: ReplyStatfs) {
            reply.statfs(1 << 28, 1 << 28, 1 << 28, 1 << 20, 1 << 20, 4096, 255, 4096);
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
        let path = drives.open("v", &tmp.path().join("drives"), "Test", None, || Ok(Tree::snapshot(&vault))).unwrap();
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

    #[test]
    fn saves_into_the_vault_and_discards_what_a_lock_interrupts() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        if !available() {
            eprintln!("skipped: no FUSE on this computer");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
        let (vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
        let vault = Arc::new(Mutex::new(vault));
        let shared = vault.clone();
        let access: Access = Box::new(move |change| Ok(change(&mut locked(&shared))?));
        let drives = Drives::default();
        let path = drives.open("v", &tmp.path().join("drives"), "Test", Some(access), || Ok(Tree::snapshot(&locked(&vault)))).unwrap();

        let stored = |name: &str| {
            let v = locked(&vault);
            let node = v.catalog.nodes.values().find(|n| n.name == name && n.meta.trashed.is_none())?;
            let mut out = Vec::new();
            v.read_object(node.current()?, &mut out, &mut |_| true).unwrap();
            Some((String::from_utf8(out).unwrap(), files::versions(&v, &node.meta.id).unwrap().len()))
        };
        let expect = |text: &str, versions: usize| Some((text.to_string(), versions));

        fs::create_dir(path.join("work")).unwrap();
        let file = path.join("work/report.txt");
        fs::write(&file, "first").unwrap();
        assert_eq!(stored("report.txt"), expect("first", 1));
        // Saving over it, then adding to it.
        fs::write(&file, "second").unwrap();
        fs::OpenOptions::new().append(true).open(&file).unwrap().write_all(b" and more").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "second and more");
        assert_eq!(stored("report.txt"), expect("second and more", 3));
        // An editor's way: a temporary file renamed over the original.
        fs::write(path.join("work/.report.tmp"), "third").unwrap();
        fs::rename(path.join("work/.report.tmp"), &file).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "third");
        assert_eq!(stored("report.txt"), expect("third", 4));
        assert!(stored(".report.tmp").is_none());

        assert!(fs::remove_dir(path.join("work")).is_err(), "not empty");
        fs::rename(&file, path.join("kept.txt")).unwrap();
        fs::remove_dir(path.join("work")).unwrap();
        // Too big to hold in memory: refused, and the rest still works.
        assert!(fs::write(path.join("huge.bin"), vec![0u8; 2 << 20]).is_err());
        fs::remove_file(path.join("huge.bin")).unwrap();

        // A lock while a program is part way through writing: nothing partial is stored.
        let mut half = fs::OpenOptions::new().write(true).truncate(true).open(path.join("kept.txt")).unwrap();
        half.write_all(b"half").unwrap();
        assert!(drives.unsaved("v"));
        drives.close(None);
        assert!(half.write_all(b" the rest").is_err());
        drop(half);
        assert_eq!(stored("kept.txt"), expect("third", 4));
        assert!(locked(&vault).check(&mut |_| true).unwrap().is_healthy());
    }
}
