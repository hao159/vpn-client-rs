#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_sstp::testing::fuzz::sstp_http_response(data));
