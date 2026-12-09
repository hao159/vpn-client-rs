#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_fortissl::testing::fuzz::ppp_control(data));
