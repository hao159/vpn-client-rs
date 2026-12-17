#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_ppp_eap::testing::fuzz::ppp_eap_tls(data));
