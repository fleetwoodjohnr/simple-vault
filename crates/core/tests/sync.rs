//! Two computers sharing a vault through a synced folder: each works offline, then a file-syncing
//! tool brings their folders together in either direction.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use simple_vault_core::crypto::{Cipher, Factors, Profile, SlotKind};
use simple_vault_core::files::{self, OnConflict};
use simple_vault_core::items::{self, ItemInput};
use simple_vault_core::vault::{CreateOptions, Vault};

fn open(dir: &Path, device: &str) -> Vault {
    Vault::unlock(dir, SlotKind::Password, &Factors::password(b"password"), device).unwrap()
}

/// Copies what is missing, as a sync tool does with new files.
fn sync(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap().flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            sync(&entry.path(), &target);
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
    sync(&a, &b);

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

    sync(&a, &b);
    sync(&b, &a);

    let expected = ["new on a", "new on b", "shared, edited on a (conflicting copy)", "shared, edited on b"];
    // Both computers reach the same state, whichever order they open in, and stay there.
    for (dir, device) in [(&a, "aaaaaaaa"), (&b, "bbbbbbbb"), (&a, "aaaaaaaa")] {
        let vault = open(dir, device);
        assert_eq!(titles(&vault), expected, "on {device}");
        assert_eq!(vault.catalog.nodes.values().filter(|n| n.name == "from-b.txt").count(), 1);
        let report = vault.check(&mut |_| true).unwrap();
        assert!(report.is_healthy(), "{report:?}");
        drop(vault);
        sync(&a, &b);
        sync(&b, &a);
    }
}
