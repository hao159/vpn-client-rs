#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_openvpn::testing::fuzz::openvpn_control_auth(data));
