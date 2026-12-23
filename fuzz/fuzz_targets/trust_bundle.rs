#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_trust::testing::fuzz::trust_bundle(data));
