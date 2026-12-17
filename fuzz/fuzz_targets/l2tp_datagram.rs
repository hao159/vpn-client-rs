#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_l2tp::testing::fuzz::l2tp_datagram(data));
