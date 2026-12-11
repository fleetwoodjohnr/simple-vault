//! Runs the real binary, with passwords on standard input and its own settings folder.

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const PASSWORD: &str = "correct horse battery";

fn cli(dir: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_simple-vault-cli"))
        .args(args)
        .current_dir(dir)
        .env("SIMPLE_VAULT_HOME", dir.join("home"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that fails early may not read its input.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn ok(dir: &Path, args: &[&str], input: &str) -> String {
    let out = cli(dir, args, input);
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn vaults_backups_and_packages() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let line = format!("{PASSWORD}\n");

    let created = ok(dir, &["create", "mine", "--profile", "performance", "--password-stdin"], &line);
    assert!(created.contains("Recovery key"));
    let list = ok(dir, &["list-vaults", "--json"], "");
    assert!(list.contains("\"name\""), "{list}");

    let session = ok(dir, &["unlock", "mine", "--password-stdin"], &format!("{line}ls\nshow 1\nhelp\nlock\n"));
    assert!(
        session.contains("Unlocked") && session.contains("run ls and use one of its numbers") && session.ends_with("Locked.\n"),
        "{session}"
    );

    let wrong = cli(dir, &["unlock", "mine", "--password-stdin"], "not it\n");
    assert!(!wrong.status.success());
    // Without a terminal or --password-stdin nothing is read from the pipe.
    assert!(!cli(dir, &["unlock", "mine"], &line).status.success());

    ok(dir, &["backup", "mine", "-o", "mine.svbackup", "--password-stdin"], &line);
    assert!(ok(dir, &["verify", "mine.svbackup", "--password-stdin"], &line).contains("backup is intact"));
    ok(dir, &["restore", "mine.svbackup", "copy", "--password-stdin"], &line);
    ok(dir, &["unlock", "copy", "--password-stdin"], &format!("{line}lock\n"));

    std::fs::create_dir(dir.join("docs")).unwrap();
    std::fs::write(dir.join("docs/a.txt"), "alpha").unwrap();
    ok(dir, &["package", "docs", "--profile", "performance", "--password-stdin"], &line);
    assert!(ok(dir, &["verify", "docs.svpack", "--password-stdin"], &line).contains("package is intact"));
    ok(dir, &["decrypt", "docs.svpack", "-o", "out", "--password-stdin"], &line);
    assert_eq!(std::fs::read_to_string(dir.join("out/docs/a.txt")).unwrap(), "alpha");
    ok(dir, &["encrypt", "docs/a.txt", "--profile", "performance", "--password-stdin"], &line);
    assert!(dir.join("a.txt.svfile").is_file());
    assert!(!cli(dir, &["encrypt", "docs", "--password-stdin"], &line).status.success());

    let generated = ok(dir, &["generate-password", "--length", "32"], "");
    assert_eq!(generated.trim().chars().count(), 32);
}
