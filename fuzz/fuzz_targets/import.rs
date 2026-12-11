#![no_main]

use libfuzzer_sys::fuzz_target;
use simple_vault_core::import::{self, Options};

fuzz_target!(|data: &[u8]| {
    let _ = import::parse(data, &Options::default());
});
