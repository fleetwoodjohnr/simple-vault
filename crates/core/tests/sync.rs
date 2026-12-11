//! Two computers sharing a vault through a synced folder: each works offline, then a file-syncing
//! tool brings their folders together in either direction.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use simple_vault_core::Result;
use simple_vault_core::crypto::{Cipher, Factors, Key, Profile, SlotKind};
use simple_vault_core::files::{self, OnConflict};
use simple_vault_core::items::{self, ItemInput};
use simple_vault_core::sync::{self, Remote};
use simple_vault_core::vault::{CreateOptions, HEADER_FILE, Vault};

fn open(dir: &Path, device: &str) -> Vault {
    Vault::unlock(dir, SlotKind::Password, &Factors::password(b"password"), device).unwrap()
}

/// Copies what is missing, as a sync tool does with new files.
fn copy_new(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap().flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_new(&entry.path(), &target);
        } else if !target.exists() && entry.file_name() != ".lock" {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn save(vault: &mut Vault, id: Option<simple_vault_core::Uuid>, title: &str) -> simple_vault_core::Uuid {
    items::save(vault, ItemInput { id, title: title.into(), ..Default::default() }).unwrap()
}

fn titles(vault: &Vault) -> Vec<String> {
    let mut all: Vec<String> = vault.catalog.items.values().map(|i| i.title.clone()).collect();
    all.sort();
    all
}

#[test]
fn offline_changes_on_two_computers_all_survive() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut vault, _) = Vault::create(&a, b"password", &options, "aaaaaaaa").unwrap();
    let shared = save(&mut vault, None, "shared");
    let doomed = save(&mut vault, None, "deleted on a");
    drop(vault);
    copy_new(&a, &b);

    // Offline: both edit the same record, each adds one, one deletes, one adds a file.
    let mut on_a = open(&a, "aaaaaaaa");
    save(&mut on_a, Some(shared), "shared, edited on a");
    save(&mut on_a, None, "new on a");
    items::set_trashed(&mut on_a, &[doomed], true).unwrap();
    items::purge(&mut on_a, &[doomed]).unwrap();
    drop(on_a);

    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut on_b = open(&b, "bbbbbbbb");
    save(&mut on_b, Some(shared), "shared, edited on b");
    save(&mut on_b, None, "new on b");
    let source = tmp.path().join("from-b.txt");
    fs::write(&source, "only b has this").unwrap();
    files::import(&mut on_b, &[source], None, OnConflict::KeepBoth, &mut |_| true).unwrap();
    drop(on_b);

    copy_new(&a, &b);
    copy_new(&b, &a);

    let expected = ["new on a", "new on b", "shared, edited on a (conflicting copy)", "shared, edited on b"];
    // Both computers reach the same state, whichever order they open in, and stay there.
    for (dir, device) in [(&a, "aaaaaaaa"), (&b, "bbbbbbbb"), (&a, "aaaaaaaa")] {
        let vault = open(dir, device);
        assert_eq!(titles(&vault), expected, "on {device}");
        assert_eq!(vault.catalog.nodes.values().filter(|n| n.name == "from-b.txt").count(), 1);
        let report = vault.check(&mut |_| true).unwrap();
        assert!(report.is_healthy(), "{report:?}");
        drop(vault);
        copy_new(&a, &b);
        copy_new(&b, &a);
    }
}

#[test]
fn another_computers_header_changes_are_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut on_a, _) = Vault::create(&a, b"password", &options, "aaaaaaaa").unwrap();
    copy_new(&a, &b);
    let mut on_b = open(&b, "bbbbbbbb");

    // A turns on keyring unlock; the sync tool replaces B's header while B has the vault open.
    on_a.add_secret_slot(SlotKind::Device, "keyring", &Key::random(), b"aaaaaaaa".to_vec()).unwrap();
    fs::copy(a.join(HEADER_FILE), b.join(HEADER_FILE)).unwrap();
    on_b.add_secret_slot(SlotKind::Device, "keyring", &Key::random(), b"bbbbbbbb".to_vec()).unwrap();

    let usable = |device: &str| on_b.header().slots.iter().filter(|s| s.kind == SlotKind::Device && s.usable_on(device)).count();
    assert_eq!((usable("aaaaaaaa"), usable("bbbbbbbb")), (1, 1));
}

#[test]
fn files_that_resurface_after_a_long_time_bring_nothing_back() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, old) = (tmp.path().join("a"), tmp.path().join("old"));
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut vault, _) = Vault::create(&a, b"password", &options, "aaaaaaaa").unwrap();
    let kept = save(&mut vault, None, "kept");
    let doomed = save(&mut vault, None, "purged");
    copy_new(&a, &old);
    items::set_trashed(&mut vault, &[doomed], true).unwrap();
    items::purge(&mut vault, &[doomed]).unwrap();
    save(&mut vault, Some(kept), "kept, newer");
    // More saves than a snapshot's history remembers.
    for _ in 0..300 {
        vault.save().unwrap();
    }
    drop(vault);
    copy_new(&old, &a);

    let vault = open(&a, "aaaaaaaa");
    assert_eq!(titles(&vault), ["kept, newer"]);
}

/// A remote that is just a folder: what the engine needs of WebDAV or S3.
struct Folder(std::path::PathBuf);

impl Remote for Folder {
    fn list(&mut self, folder: &str) -> Result<Vec<(String, u64)>> {
        Ok(fs::read_dir(self.0.join(folder))
            .map(|entries| entries.flatten().map(|e| (e.file_name().into_string().unwrap(), e.metadata().unwrap().len())).collect())
            .unwrap_or_default())
    }
    fn get(&mut self, name: &str, into: &mut dyn std::io::Write, limit: u64) -> Result<bool> {
        let Ok(file) = fs::File::open(self.0.join(name)) else { return Ok(false) };
        sync::copy_limited(file, into, limit)?;
        Ok(true)
    }
    fn put(&mut self, name: &str, from: &mut dyn std::io::Read, size: u64) -> Result<()> {
        fs::create_dir_all(self.0.join(name).parent().unwrap())?;
        assert_eq!(std::io::copy(from, &mut fs::File::create(self.0.join(name))?)?, size);
        Ok(())
    }
    fn delete(&mut self, name: &str) -> Result<()> {
        let _ = fs::remove_file(self.0.join(name));
        Ok(())
    }
}

fn through(vault: &mut Vault, remote: &Path) -> Result<sync::Report> {
    sync::sync(vault, &mut Folder(remote.to_path_buf()), &mut |_| true)
}

fn add_file(vault: &mut Vault, dir: &Path, name: &str) {
    let source = dir.join(name);
    fs::write(&source, name).unwrap();
    files::import(vault, &[source], None, OnConflict::KeepBoth, &mut |_| true).unwrap();
}

#[test]
fn two_computers_through_a_remote() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b, remote) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("remote"));
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut on_a, _) = Vault::create(&a, b"password", &options, "aaaaaaaa").unwrap();
    let shared = save(&mut on_a, None, "shared");
    add_file(&mut on_a, tmp.path(), "first.txt");
    through(&mut on_a, &remote).unwrap();

    let factors = Factors::password(b"password");
    assert!(sync::download(&mut Folder(remote.clone()), &b, &Factors::password(b"wrong"), "bbbbbbbb", &mut |_| true).is_err());
    let mut on_b = sync::download(&mut Folder(remote.clone()), &b, &factors, "bbbbbbbb", &mut |_| true).unwrap();
    assert_eq!(titles(&on_b), ["shared"]);

    // Nothing changed: nothing moves, however often either side syncs.
    for _ in 0..2 {
        for vault in [&mut on_a, &mut on_b] {
            let report = through(vault, &remote).unwrap();
            assert_eq!((report.uploaded, report.downloaded), (0, 0));
        }
    }

    save(&mut on_a, Some(shared), "shared, a");
    std::thread::sleep(std::time::Duration::from_millis(5));
    save(&mut on_b, Some(shared), "shared, b");
    add_file(&mut on_b, tmp.path(), "second.txt");
    through(&mut on_a, &remote).unwrap();
    through(&mut on_b, &remote).unwrap();
    through(&mut on_a, &remote).unwrap();
    let both = ["shared, a (conflicting copy)", "shared, b"];
    assert_eq!(titles(&on_a), both);
    assert_eq!(titles(&on_b), both);
    assert!(on_a.check(&mut |_| true).unwrap().is_healthy());
    assert_eq!(on_a.catalog.nodes.len(), 2);

    // A password change reaches the other computer, and is not undone by it.
    on_a.change_password(b"changed", None, Profile::Performance.kdf(), None).unwrap();
    through(&mut on_a, &remote).unwrap();
    through(&mut on_b, &remote).unwrap();
    assert!(on_b.verify(SlotKind::Password, &Factors::password(b"changed")));
    through(&mut on_a, &remote).unwrap();
    assert!(on_a.verify(SlotKind::Password, &Factors::password(b"changed")));

    // After a key rotation the old copy is refused, and sends nothing.
    on_a.rotate(b"changed", None, Profile::Performance.kdf(), Cipher::Aes256Gcm, &mut |_| true).unwrap();
    save(&mut on_b, None, "made after the rotation");
    let before = fs::read_dir(remote.join("catalog")).unwrap().count();
    assert!(through(&mut on_a, &remote).is_err());
    assert_eq!(fs::read_dir(remote.join("catalog")).unwrap().count(), before);
}

#[test]
fn a_tampering_server_is_noticed() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b, remote) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("remote"));
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut on_a, _) = Vault::create(&a, b"password", &options, "aaaaaaaa").unwrap();
    add_file(&mut on_a, tmp.path(), "file.txt");
    through(&mut on_a, &remote).unwrap();
    let shard = fs::read_dir(remote.join("objects")).unwrap().next().unwrap().unwrap().path();
    let object = fs::read_dir(shard).unwrap().next().unwrap().unwrap().path();
    let mut bytes = fs::read(&object).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&object, bytes).unwrap();
    assert!(sync::download(&mut Folder(remote.clone()), &b, &Factors::password(b"password"), "bbbbbbbb", &mut |_| true).is_err());
    assert!(!b.join(HEADER_FILE).exists() && !b.join("objects").exists());

    // Someone else's vault in the remote folder is never overwritten.
    let (mut other, _) = Vault::create(&tmp.path().join("other"), b"password", &options, "cccccccc").unwrap();
    assert!(through(&mut other, &remote).is_err());
}

#[test]
fn a_transfer_stops_inside_a_file_when_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, remote) = (tmp.path().join("a"), tmp.path().join("remote"));
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut vault, _) = Vault::create(&a, b"password", &options, "aaaaaaaa").unwrap();
    let source = tmp.path().join("big");
    fs::write(&source, vec![1u8; 4 << 20]).unwrap();
    files::import(&mut vault, &[source], None, OnConflict::KeepBoth, &mut |_| true).unwrap();
    // Far fewer checks than the file has chunks, but more than precede its upload.
    let mut left = 20;
    let stopped = sync::sync(&mut vault, &mut Folder(remote.clone()), &mut |_| {
        left -= i32::from(left > 0);
        left > 0
    });
    assert!(matches!(stopped, Err(simple_vault_core::Error::Cancelled)), "{stopped:?}");
    let sent = fs::read_dir(remote.join("objects")).unwrap().flatten().flat_map(|d| fs::read_dir(d.path()).unwrap().flatten());
    let sizes: Vec<u64> = sent.map(|f| f.metadata().unwrap().len()).collect();
    assert!(sizes.len() == 1 && sizes[0] < 4 << 20, "{sizes:?}");
    assert!(!remote.join("vault.svault").exists() && !remote.join("catalog").exists());
}
