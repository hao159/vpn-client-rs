#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_anyconnect::testing::fuzz::anyconnect_stream(data));
