#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_openvpn::testing::fuzz::openvpn_key_method(data));
