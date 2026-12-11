#![no_main]

use libfuzzer_sys::fuzz_target;
use simple_vault_core::package;

// What is read from a package before its password is known.
fuzz_target!(|data: &[u8]| {
    let path = std::env::temp_dir().join(format!("simple-vault-fuzz-{}.svpack", std::process::id()));
    if std::fs::write(&path, data).is_ok() {
        let _ = package::peek(&path);
    }
});
