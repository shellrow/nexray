#![no_main]

use libfuzzer_sys::fuzz_target;
use nexray_filter::compile;

const MAX_INPUT: usize = 64 << 10;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    if let Ok(source) = std::str::from_utf8(data) {
        let _ = compile(source);
    }
});
