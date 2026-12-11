#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_ipsec::testing::fuzz::ike_create_child_sa(data));
