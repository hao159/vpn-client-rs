#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_ipsec::testing::fuzz::eap_mschapv2(data));
