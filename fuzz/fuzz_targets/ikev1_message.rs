#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_ipsec::testing::fuzz::ikev1_message(data));
