#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_wireguard::testing::fuzz::ip_packet_filters(data));
