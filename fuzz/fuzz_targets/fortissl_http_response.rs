#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| vpn_fortissl::testing::fuzz::fortissl_http_response(data));
