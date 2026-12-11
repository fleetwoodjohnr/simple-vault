//! The snapshot a drive is built from.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{Read, Seek, SeekFrom};

use simple_vault_core::crypto::{Cipher, Profile};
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
