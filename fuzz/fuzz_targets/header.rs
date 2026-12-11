#![no_main]

use libfuzzer_sys::fuzz_target;
use simple_vault_core::vault::Header;

fuzz_target!(|data: &[u8]| {
    let _ = Header::parse(data);
});
