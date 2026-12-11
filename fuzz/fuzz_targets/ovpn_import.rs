#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_client::testing::fuzz::ovpn_import(data));
