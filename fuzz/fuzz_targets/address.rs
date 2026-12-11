#![no_main]

use libfuzzer_sys::fuzz_target;
use simple_vault_core::otp::Otp;
use simple_vault_core::web;

// What a web page or a QR code can hand over.
fuzz_target!(|data: (&str, &str)| {
    let _ = web::relation(data.0, data.1);
    let _ = Otp::parse(data.0).map(|o| o.code(1_700_000_000));
});
