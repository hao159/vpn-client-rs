# Fuzz campaign, 2026-12-09

All 22 cargo-fuzz targets ran for 30 minutes on a local machine. No target found a crash, a timeout or an out-of-memory input.

## Setup

- Commit: 9a9a5a3 for the 21 parser targets; 6953ecd for `netstack_ingress`, which was added afterwards.
- Toolchain: nightly-2026-12-01 (rustc 1.102.0-nightly), cargo-fuzz 0.13.2, libFuzzer through `libfuzzer-sys` 0.4.
- Machine: 4 cores, Linux 6.12. Three targets ran at a time, through `ak host gate`.
- libFuzzer options: `-max_total_time=1800 -rss_limit_mb=1536 -timeout=10`. A single input that runs longer than 10 seconds or uses more than 1.5 GiB counts as a finding.
- Seed corpus: `fuzz/corpus/<target>`, built by `fuzz/extract-seeds.sh` from the unit-test fixtures. New inputs went to a scratch directory, so the committed corpus is unchanged.
- Run start: 2026-12-09 14:03 UTC for the parser targets. `netstack_ingress` ran on its own afterwards.

## Results

"Coverage" is libFuzzer's edge count (`cov`) and feature count (`ft`) at the end of the run. "Corpus" is the number and total size of the inputs libFuzzer kept.

| Target | Time | Executions | Edges | Features | Corpus | Findings |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `dns_answer` | 30 min | 27,302,622 | 3242 | 11045 | 2349 (492Kb) | none |
| `esp_open` | 30 min | 4,570,068 | 679 | 3083 | 285 (83Kb) | none |
| `eap_mschapv2` | 30 min | 23,745,188 | 658 | 1230 | 196 (20Kb) | none |
| `fortissl_frames` | 30 min | 79,823,231 | 75 | 353 | 51 (19Kb) | none |
| `fortissl_http_response` | 30 min | 42,396,190 | 719 | 2442 | 921 (171Kb) | none |
| `fortissl_form` | 30 min | 7,334,120 | 554 | 3297 | 1004 (324Kb) | none |
| `fortissl_xml` | 30 min | 22,213,674 | 2403 | 10705 | 3145 (1416Kb) | none |
| `ike_auth_reply` | 30 min | 4,467,271 | 3647 | 9724 | 1088 (1075Kb) | none |
| `ike_gateway_id` | 30 min | 212,890,473 | 176 | 585 | 289 (7946b) | none |
| `ike_message` | 30 min | 71,595,391 | 590 | 2172 | 442 (145Kb) | none |
| `ike_sk_open` | 30 min | 7,622,914 | 1220 | 5843 | 642 (312Kb) | none |
| `ip_packet_filters` | 30 min | 248,792,705 | 66 | 86 | 12 (249b) | none |
| `openvpn_control` | 30 min | 1,861,685 | 1988 | 3900 | 374 (63Kb) | none |
| `openvpn_data_open` | 30 min | 62,776,866 | 234 | 235 | 18 (371b) | none |
| `openvpn_key_method` | 30 min | 337,573,779 | 61 | 62 | 14 (961b) | none |
| `openvpn_packet` | 30 min | 277,499,980 | 108 | 130 | 21 (359b) | none |
| `openvpn_push` | 30 min | 52,580,439 | 638 | 2775 | 1615 (281Kb) | none |
| `ppp_control` | 30 min | 74,444,383 | 382 | 840 | 211 (14652b) | none |
| `profile_toml` | 30 min | 10,248,553 | 4342 | 20046 | 5243 (1990Kb) | none |
| `saml_callback` | 30 min | 107,353,353 | 472 | 1518 | 582 (66Kb) | none |
| `wireguard_filter` | 30 min | 204,949,439 | 98 | 140 | 35 (1186b) | none |
| `netstack_ingress` | 30 min | 2,388,980 | 2532 | 10077 | 880 (494Kb) | none |

`fuzz/artifacts/` holds no file after the campaign.

## Reading the numbers

- Small edge counts mostly reflect small code. `openvpn_key_method`, `openvpn_packet`, `ip_packet_filters`, `wireguard_filter` and `fortissl_frames` each fuzz one bounded decoder or filter. The first four stopped finding new inputs within the first 5% of their executions. `fortissl_frames` kept finding new byte-boundary splits until late in its run, but its edge count stayed small.
- `openvpn_data_open` and `esp_open` reach past authentication only because the target seals its own packets first with a known key, then mutates them. Mutated ciphertext fails the tag check, so these targets mainly cover the framing, replay-window and length checks around the AEAD.
- The stateful targets (`ike_auth_reply`, `ike_sk_open`, `openvpn_control`, `eap_mschapv2`) pin their session IDs and challenges so the fuzzer reaches the parsers behind them.
- A clean 30-minute run shows that these inputs did not crash the code. It does not show that no crashing input exists. `.github/workflows/fuzz.yml` replays every committed corpus on pull requests and on pushes to main, and fuzzes every target for 10 minutes on a weekly schedule.

## Findings

None.
