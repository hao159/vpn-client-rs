#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_wireguard::testing::fuzz::wireguard_filter(data));
