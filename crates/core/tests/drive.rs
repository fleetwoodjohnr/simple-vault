//! The snapshot a drive is built from.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{Read, Seek, SeekFrom};

use simple_vault_core::crypto::{Cipher, Factors, Profile, SlotKind};
use simple_vault_core::drive::{ROOT, Tree};
use simple_vault_core::files::{self, OnConflict};
use simple_vault_core::vault::{CreateOptions, Vault};

#[test]
fn shows_what_is_not_in_the_trash_and_reads_any_part() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("in/docs");
    fs::create_dir_all(source.join("old")).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(source.join("big.bin"), &big).unwrap();
    fs::write(source.join("old/gone.txt"), b"gone").unwrap();

    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
    files::import(&mut vault, &[source], None, OnConflict::KeepBoth, &mut |_| true).unwrap();
    let old = vault.catalog.nodes.values().find(|n| n.name == "old").unwrap().meta.id;
    files::set_trashed(&mut vault, &[old], true).unwrap();

    let tree = Tree::snapshot(&vault);
    drop(vault); // reading does not need the vault
    let docs = tree.get(ROOT).unwrap().children["docs"];
    let inside = &tree.get(docs).unwrap().children;
    assert_eq!(inside.keys().collect::<Vec<_>>(), ["big.bin"]);

    let mut file = tree.open(inside["big.bin"]).unwrap();
    for (at, len) in [(0, 10), (65_530, 20), (199_990, 10), (100, 70_000)] {
        file.seek(SeekFrom::Start(at as u64)).unwrap();
        let mut got = vec![0; len];
        file.read_exact(&mut got).unwrap();
        assert_eq!(got, big[at..at + len]);
    }
    assert!(tree.open(docs).is_err());
    assert!(tree.get(0).is_none() && tree.get(99).is_none());
}

#[test]
fn saving_renaming_and_removing_keep_history_and_trash() {
    let tmp = tempfile::tempdir().unwrap();
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let dir = tmp.path().join("v");
    let (mut vault, _) = Vault::create(&dir, b"password", &options, "aaaaaaaa").unwrap();
    let mut tree = Tree::snapshot(&vault);

    let folder = tree.create(&mut vault, ROOT, "work", true).unwrap();
    let report = tree.create(&mut vault, folder, "report.txt", false).unwrap();
    tree.save(&mut vault, report, b"first").unwrap();
    assert!(tree.create(&mut vault, folder, "Report.TXT", false).is_err(), "differs only in case");
    assert!(tree.name_taken(folder, "REPORT.txt", None) && !tree.name_taken(folder, "REPORT.txt", Some(report)));

    // How an editor saves: write a temporary file, then rename it over the original.
    let temp = tree.create(&mut vault, folder, ".report.tmp", false).unwrap();
    tree.save(&mut vault, temp, b"second").unwrap();
    tree.rename(&mut vault, folder, ".report.tmp", folder, "report.txt").unwrap();
    let inside = &tree.get(folder).unwrap().children;
    assert_eq!(inside.keys().collect::<Vec<_>>(), ["report.txt"]);
    assert_eq!(inside["report.txt"], temp);

    let lock = tree.create(&mut vault, folder, ".lock", false).unwrap();
    tree.save(&mut vault, lock, b"x").unwrap();
    tree.remove(&mut vault, folder, ".lock").unwrap();
    assert!(tree.remove(&mut vault, ROOT, "work").is_err(), "not empty");
    tree.rename(&mut vault, folder, "report.txt", ROOT, "final.txt").unwrap();
    tree.remove(&mut vault, ROOT, "work").unwrap();
    drop(tree);
    drop(vault);

    // Everything reached the disk.
    let mut vault = Vault::unlock(&dir, SlotKind::Password, &Factors::password(b"password"), "aaaaaaaa").unwrap();
    let node = vault.catalog.nodes.values().find(|n| n.name == "final.txt").unwrap();
    let (id, versions) = (node.meta.id, files::versions(&vault, &node.meta.id).unwrap().len());
    assert_eq!(versions, 2, "the first save is in history, the empty and temporary files are not");
    assert_eq!(vault.catalog.nodes.values().filter(|n| n.meta.trashed.is_some()).count(), 1, "only the folder is in the Trash");
    let mut out = Vec::new();
    let current = files::get(&vault, &id).unwrap().current().unwrap().clone();
    vault.read_object(&current, &mut out, &mut |_| true).unwrap();
    assert_eq!(out, b"second");
    assert!(vault.check(&mut |_| true).unwrap().is_healthy());

    // The storage limit holds here too.
    vault.catalog.settings.quota_mb = 1;
    let mut tree = Tree::snapshot(&vault);
    let number = tree.get(ROOT).unwrap().children["final.txt"];
    assert!(tree.save(&mut vault, number, &vec![0; 2 << 20]).is_err());
}

/// Some editors save by moving the original aside and writing a new file. The history then stays
/// with the file moved aside, which ends up in the Trash: nothing is lost, but not where one
/// would first look. Help says so.
#[test]
fn a_backup_style_save_leaves_the_history_in_the_trash() {
    let tmp = tempfile::tempdir().unwrap();
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
    let mut tree = Tree::snapshot(&vault);
    let a = tree.create(&mut vault, ROOT, "a.txt", false).unwrap();
    tree.save(&mut vault, a, b"one").unwrap();
    tree.save(&mut vault, a, b"two").unwrap();
    // Seen as if from a later session: not a file the program just made.
    let mut tree = Tree::snapshot(&vault);

    tree.rename(&mut vault, ROOT, "a.txt", ROOT, "a.txt~").unwrap();
    let new = tree.create(&mut vault, ROOT, "a.txt", false).unwrap();
    tree.save(&mut vault, new, b"three").unwrap();
    tree.remove(&mut vault, ROOT, "a.txt~").unwrap();

    let count = |trashed: bool| {
        let node = vault.catalog.nodes.values().find(|n| n.meta.trashed.is_some() == trashed).unwrap();
        files::versions(&vault, &node.meta.id).unwrap().len()
    };
    assert_eq!((count(false), count(true)), (1, 2));
}
