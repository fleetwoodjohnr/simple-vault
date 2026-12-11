//! Killing the process while it writes must never damage a vault: every change that had been
//! reported as done is still there, and the integrity check passes.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use simple_vault_core::crypto::{Cipher, Factors, Profile, SlotKind};
use simple_vault_core::files::{self, OnConflict};
use simple_vault_core::items::{self, ItemInput};
use simple_vault_core::vault::{CreateOptions, Vault};

fn unlock(dir: &Path) -> Vault {
    Vault::unlock(dir, SlotKind::Password, &Factors::password(b"password"), "aaaaaaaa").expect("the vault opens after a kill")
}

/// The child process: adds a file and a record, says so, forever.
fn writer(dir: &Path) -> ! {
    let mut vault = unlock(dir);
    let source = dir.with_extension("source");
    let mut n = vault.catalog.items.len();
    loop {
        std::fs::write(&source, vec![n as u8; 100_000 + n]).unwrap();
        files::import(&mut vault, std::slice::from_ref(&source), None, OnConflict::KeepBoth, &mut |_| true).unwrap();
        items::save(&mut vault, ItemInput { title: format!("record {n}"), ..Default::default() }).unwrap();
        println!("saved {n}");
        std::io::stdout().flush().unwrap();
        n += 1;
    }
}

#[test]
fn killed_writers_lose_nothing_reported() {
    if let Some(dir) = std::env::var_os("CRASH_WRITER") {
        writer(Path::new(&dir));
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("v");
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    drop(Vault::create(&dir, b"password", &options, "aaaaaaaa").unwrap());

    let mut confirmed = 0;
    for round in 0..15 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "killed_writers_lose_nothing_reported", "--nocapture"])
            .env("CRASH_WRITER", &dir)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reports = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| l.rsplit_once("saved ").and_then(|(_, n)| n.parse::<usize>().ok()));
        for n in reports.by_ref().take(1 + round % 4) {
            confirmed = n + 1;
        }
        // Land the kill at different points inside the next write.
        std::thread::sleep(Duration::from_micros(700 * round as u64));
        child.kill().unwrap();
        child.wait().unwrap();

        let vault = unlock(&dir);
        for n in 0..confirmed {
            assert!(vault.catalog.items.values().any(|i| i.title == format!("record {n}")), "record {n} lost in round {round}");
        }
        let report = vault.check(&mut |_| true).unwrap();
        assert!(report.is_healthy(), "round {round}: {report:?}");
    }
    assert!(confirmed >= 15);
}
