#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_netstack::testing::fuzz::netstack_ingress(data));
