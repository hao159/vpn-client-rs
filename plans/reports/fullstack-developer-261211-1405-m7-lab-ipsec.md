## Phase Implementation Report: IPsec lab interop

### Executed Phase
- Phase: lab interop and leak runs, IPsec parts only (Files bullet 2, the vpn-ipsec and vpn-client IPsec live tests, steps 1, 2 and 5 for IPsec)
- Plan: `plans/261211-1127-m7-production-openvpn-ipsec/`
- Status: completed

Every new IPsec case passes live against stock strongSwan 6.0.1, three times each, with no failed run. One client bug surfaced and is fixed: a client-initiated CHILD SA rekey could never succeed against a gateway whose PFS group differs from the IKE SA's group. The rekey key derivation now has a known-answer test from a strongSwan capture.

### Versions
| Item | Value |
|---|---|
| Gateway and oracle | strongSwan `6.0.1-6+deb13u9`, image `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`, kernel-libipsec (userspace ESP), XFRM blocked by seccomp |
| Lab VM | `10.222.1.115`, Docker 29.6.1, kernel 5.15.0-202-generic |
| Runner | rustc and cargo 1.100.1, Python 3.13.5, kernel 6.12.118+deb13-amd64 |

### Fixture changes
- `scripts/interop/m3-swanctl.conf`: six new connections, each with its own EAP user, secret and pool (`10.209.0.5` to `.10`):
  - `rw-rekey`: CHILD `rekey_time = 30s` and IKE `rekey_time = 90s`, `rand_time = 0s`;
  - `rw-rekey-pfs`: the same, with `esp_proposals = aes256gcm16-ecp256`;
  - `rw-client-rekey`: IKE and CHILD `rekey_time = 0s`, CHILD `life_time = 120s`;
  - `rw-client-rekey-pfs`: the same, with `esp_proposals = aes256gcm16-aes128gcm16-ecp384` while the IKE SA uses ECP-256;
  - `rw-reauth`: `reauth_time = 70s`, `over_time = 30s`;
  - `rw-dns`: a plain connection.
- `scripts/interop/m3-fixture.sh`:
  - adds the users;
  - adds a UDP echo (`socat`) and the tunnel DNS responder (`m1-dns-peer.py`, under `python3`) on `10.209.0.1`, answering a run-unique `svc-<hex>.m3.test` with `192.0.2.53` and `2001:db8::53`;
  - adds `user-env <user>` and `dns-stats`;
  - adds the `kat-rekey` variant.
- `scripts/interop/run-m3.sh`:
  - adds the Cargo cases `child-rekey`, `ike-rekey`, `rekey-pfs`, `client-rekey` and `client-rekey-pfs` (both with `--features testing`), `reauth` and `udp-dns`, plus the groups `all-long` (which `all` now includes) and `kat-rekey`;
  - every Cargo case now runs as its own user;
  - the gateway log is checked on the case's own slice, with minimum counts per case;
  - any `CHILD_SA rekeying failed`, `IKE_SA rekeying failed`, `no acceptable proposal found`, `closing expired CHILD_SA` or `did not reauthenticate` fails the case.
- `scripts/interop/m3-kat-check.py`: adds `extract-rekey` and a rekey schema; `check` and `values` pick the schema by the first key.

### Runs (step 2)
All runs went through `ak host gate --`. The gate never held on disk alone, so `--min-free-gb` was not used. Every run tore down its containers and network, passed the tree leak check, left the runner's host snapshot unchanged, and left the VM's IPsec module set unchanged.

| Run id | Case | Result |
|---|---|---|
| `m3-20261211222714-2171784-1eafad32` | `all-lab`: oracle, probe, smoke, data, echo | PASS (regression after the fixture changes) |
| `m3-20261211222845-2173329-181222ca` | `all-long`, run 1 | PASS, all 7 cases |
| `m3-20261211223944-2179798-9204f0a9` | `all-long`, run 2 | PASS, all 7 cases |
| `m3-20261211224939-2191003-cbb1e506` | `all-long`, run 3 | PASS, all 7 cases |
| `m3rt-20261211223836-2178422-c96325ed` | `retry` | PASS |
| `m3katr-20261211222306-2163659-39847438` | `kat-rekey` | PASS; fixture written |

The first `all-long` attempt never reached the VM. Its runs failed for two reasons. A Rust borrow error in the new reauth test stopped the build before any VM resource existed. The `*)` dispatch branch caught `all-lab`, so that run brought a fixture up and tore it down cleanly without running a case. Both are fixed. The `kat-rekey` attempt `m3katr-20261211222125-2161862-edda1187` failed in the extractor: the line counter redirected on the VM instead of inside the container. That is fixed too, and it tore down cleanly.

Per case, run 1 (runs 2 and 3 below). The gateway counts come from the case's own log slice.

| Case | Test | Client evidence | Gateway evidence |
|---|---|---|---|
| child-rekey | `live_child_rekey` (75 s) | 150 of 151 echoes answered, longest gap 501 ms; 2 gateway CHILD rekeys answered | 2 x `rekeyed CHILD_SA ... with SPIs` |
| ike-rekey | `live_ike_rekey` (105 s) | 210 of 210, gap 501 ms; 1 IKE rekey and 3 CHILD rekeys answered | `IKE_SA rw-rekey[N] rekeyed between`; 3 x `rekeyed CHILD_SA` |
| rekey-pfs | `live_rekey_pfs` (75 s) | 150 of 150, gap 501 ms; 2 CHILD rekeys | 2 x `rekeyed CHILD_SA`; 2 x `selected proposal: ESP:AES_GCM_16_256/ECP_256/NO_EXT_SEQ` |
| client-rekey | `live_client_rekey` (100 s; client lifetimes 20 s and 45 s) | 200 of 200, gap 501 ms; 4 client CHILD rekeys and 2 IKE rekeys, none by the gateway, none declined | 4 x `rekeyed CHILD_SA`; 2 x `IKE_SA rw-client-rekey[N] rekeyed between` |
| client-rekey-pfs | `live_client_rekey_pfs` (100 s) | 200 of 201, gap 501 ms; 4 CHILD rekeys, each retried once in group 20; 2 IKE rekeys | 4 x `key exchange method ECP_256 unacceptable, requesting ECP_384`; 8 x `selected proposal: ESP:AES_GCM_16_256/ECP_384/NO_EXT_SEQ`; 4 x `rekeyed CHILD_SA`; 2 x IKE `rekeyed between` |
| reauth | `live_reauth_rebind` | at 63 s: `Reconnecting { attempt: 0 }`, then `Connecting`, then `Connected`; same tunnel config; TCP echo before and after | 2 x `IKE_SA rw-reauth[N] established`; 2 x `IKE_AUTH response ... N(AUTH_LFT)`; 2 x `received DELETE for IKE_SA rw-reauth[` (reauthentication and disconnect); no `did not reauthenticate` |
| udp-dns | `live_ipsec_udp_dns` | UDP echo of 60 bytes from `10.209.0.1:7`; `svc-dff262b8.m3.test` resolved to `{192.0.2.53, 2001:db8::53}` through `10.209.0.1` | responder counts: A x1, AAAA x1 over UDP |

Runs 2 and 3 gave the same counts on every case, with these echo results:
- child-rekey: 150 of 150 and 150 of 150;
- ike-rekey: 210 of 210 and 210 of 211;
- rekey-pfs: 150 of 151 and 150 of 150;
- client-rekey: 200 of 200 and 200 of 201;
- client-rekey-pfs: 200 of 200 and 200 of 200.

The longest gap in any run was 507 ms. Echo requests go out every 500 ms, and the test limits are 3 s and 90 %. A reply missing in the middle of the stream would have made a gap of about 1 s. So where one reply is missing, it is the last request, sent as the soak window closed. No echo was lost across any rekey, and the lab's known return-path loss did not show up in these runs. Reauth reconnected at 63 s in all three runs, with the same state sequence. udp-dns resolved its run-unique name (`svc-072db00f`, `svc-dddbdfbf`), A x1 and AAAA x1 each.

So all 7 new cases pass 3 of 3 (gate: 2 of 3).

A run-unique `.test` name that only the tunnel responder knows, together with matching responder counts, shows that the lookups went through the tunnel. Host DNS at the syscall level is the leak audit's scope (step 4, not in this pass).

### Oracle runs (step 1)
- The reference strongSwan client ran in `all-lab` (`rw-oracle`: TCP echo, userspace ESP).
- It also ran in `kat-rekey`, against `rw-oracle` and `rw-rekey-pfs`. There the gateway rekeyed a CHILD SA without and with ECP-256, and an IKE SA. Each rekey logged `rekeyed CHILD_SA` or `IKE_SA rw-oracle[3] rekeyed between`, with the pinned proposals selected.
- N/A: an oracle run on `rw-rekey`'s timers, `rw-client-rekey(-pfs)`, `rw-reauth` and `rw-dns`. The fixture's oracle has only its own identity. These connections are checked by the gateway-side assertions above, which take the gateway's own log as the authority.

### Client bug found and fixed
- **Failure.** `live_client_rekey_pfs` failed at 22 s. strongSwan logged `received proposals: ESP:AES_GCM_16_256/ECP_256/NO_EXT_SEQ, ESP:AES_GCM_16_256/NO_EXT_SEQ`, `no acceptable KEY_EXCHANGE_METHOD found` and `generating CREATE_CHILD_SA response [ N(NO_PROP) ]`. The client retried, the CHILD SA expired, and the tunnel ended.
- **Cause.** `child_rekey_offer` put only the IKE SA's group in proposal 1. strongSwan matches the proposal before it checks the KE payload (`child_create.c:800-835`, `1153-1203`). A PFS policy in a group we did not list therefore draws `NO_PROPOSAL_CHOSEN`, never `INVALID_KE_PAYLOAD`, and the existing rebuild-once path never ran.
- **Fix** (`crates/vpn-ipsec/src/proposal.rs`). Proposal 1 now lists the KEi group first and then every other supported group (ECP-256, X25519, ECP-384). The gateway answers `INVALID_KE_PAYLOAD(ECP_384)`, and the existing rebuild sends the request again in that group. The reply check is unchanged: the chosen group must be the KEi group.
- **Regression tests.**
  - `the_child_rekey_offer_lists_every_group_with_the_key_share_group_first` fails without the fix.
  - The driver test peer now answers with one KE transform, as a real gateway does, instead of echoing the whole proposal.
- **Live result.** Every client CHILD rekey on `rw-client-rekey-pfs` is retried once in group 20 and then succeeds.
- **Decision impact.** The design ("proposal 1 with the IKE SA's group, proposal 2 without") stays. Proposal 1 only gains the other groups, which is what this phase's plan expected (the first KEi draws `INVALID_KE_PAYLOAD`).

### Rekey known-answer tests (step 5)
- **Capture.** `run-m3.sh kat-rekey` on run `m3katr-20261211222306-2163659-39847438`. The gateway log ran at `ike 4, chd 4`, between a stock strongSwan 6.0.1 client and gateway (`aes256gcm16-prfsha256-ecp256`, ESP `aes256gcm16` and `aes256gcm16-ecp256`). The rekeys were triggered with `swanctl --rekey --child-id` and `--ike`. The run was torn down, and its leak check passed.
- **Extraction.** Each step's dumps come from its own slice of the log (line marks after each step). The extractor checks the pinned proposals, exactly one rekey line per step, the 32-byte nonce split of strongSwan's `seed`/`nonces` dumps, and that the PFS seed starts with the logged ECP secret. The IKE SPIs come from the gateway's `swanctl --list-sas` after the old SA was deleted.
- **Fixture.** `crates/vpn-ipsec/tests/fixtures/kat-rekey-strongswan-6.0.1.txt` has 22 schema-checked values. The header says they are lab-only values from a torn-down run.
- **Test.** `keys::tests::strongswan_rekey_capture_reproduces_every_key` reproduces, byte for byte:
  - the non-PFS CHILD rekey keys (`prf+(SK_d, Ni | Nr)`);
  - the ECP-256 PFS CHILD rekey keys (`prf+(SK_d, g^ir | Ni | Nr)`);
  - the rekeyed IKE SA's SKEYSEED (`prf(SK_d(old), g^ir | Ni | Nr)`);
  - the rekeyed IKE SA's `SK_d`, `SK_ei`, `SK_er`, `SK_pi` and `SK_pr`.

  It passed on the first try, so no derivation change was needed.

### Does strongSwan delete the responder's new CHILD SA when it rejects our rekey response?
Yes, but in 6.0.1 it is not a delete of the new SA alone. When strongSwan, as the rekey initiator, cannot use the responder's answer outside a collision, `child_create` sets up a delete of the failed SA (`delete_failed_sa`, `child_create.c:2199-2211`, DELETE built by `build_i_delete`, `:2178-2194`, naming strongSwan's own inbound SPI). `child_rekey` then takes the `handle_local_failure` path (`child_rekey.c:840-895`). It sends one INFORMATIONAL that deletes both the failed replacement and the original SA (`build_i_delete_both_recreate`, `:216-238`), and then creates a fresh CHILD SA.

A DELETE of the new SA alone happens only when strongSwan lost a collision (`build_i_delete_replacement`, `:192-199`), or when the peer already deleted the old SA (`build_i_delete_replacement_recreate`).

For our driver, this means:
- The rollback branch (DELETE names the current SA while an undeleted previous one exists, `driver.rs:1003-1011`) is not what 6.0.1 sends for a plain rejection.
- The two-SPI DELETE takes the other branch, `TunnelLost("gateway deleted the child SA")`, which is the right outcome. Both SAs are gone, and the strongSwan re-create (an additional CHILD SA) would be refused anyway. A rebinding session reconnects.
- New driver test: `a_gateway_that_deletes_the_new_and_the_old_child_sa_ends_the_tunnel`.
- The rollback branch stays useful for a gateway that deletes only the new SA.

This is confirmed from the 6.0.1 source (fetched from the `6.0.1` tag), not by a live fault injection. The client has no hook to corrupt its own rekey response, and adding one was outside this scope.

### Other fixes in owned files
- `live_ipsec_data` (existing) expected `HandshakeCompleted` as the first engine event. The engine now sends `RemoteSelected` first, so the test would fail live. A shared `expect_handshake` helper accepts `RemoteSelected { remote }` naming the configured gateway, then `HandshakeCompleted`. The new soak uses the same helper.

### Files Modified
- `scripts/interop/m3-fixture.sh`, `run-m3.sh`, `m3-swanctl.conf`, `m3-kat-check.py`
- `crates/vpn-ipsec/src/proposal.rs`: the fix and its test
- `crates/vpn-ipsec/src/keys.rs`: the rekey KAT
- `crates/vpn-ipsec/src/testing/fixtures.rs`: the rekey schema and `Kat::load_rekey`
- `crates/vpn-ipsec/src/driver/tests.rs`: the peer answers with one group, and the two-SPI DELETE test
- `crates/vpn-ipsec/tests/live_ipsec_steps.rs`: five live tests, the soak and the log capture
- `crates/vpn-ipsec/tests/fixtures/kat-rekey-strongswan-6.0.1.txt`: new
- `crates/vpn-ipsec/Cargo.toml`: `tracing-subscriber` dev-dependency, for the in-memory driver log the live tests count; `Cargo.lock` follows
- `crates/vpn-client/tests/live_ipsec.rs`: `live_reauth_rebind`, `live_ipsec_udp_dns`, shared helpers

### Tests Status
- `cargo fmt --all --check`: pass.
- `ak host gate -- cargo clippy --workspace --all-targets --all-features -- -D warnings`: pass.
- `ak host gate -- cargo test -p vpn-ipsec --all-features`: 246 unit tests plus the doctest, pass.
- `cargo test -p vpn-ipsec --tests` (default features, so the client rekey live tests are compiled out): pass; `cargo test -p vpn-ipsec --doc` (the compile-fail doctest): pass.
- `ak host gate -- cargo test -p vpn-client-rs --all-features`: pass, no failures.
- `m3-kat-check.py selftest` and `check` on both fixtures: pass; `bash -n` on both scripts: pass.
- Live: see Runs.

### Issues and follow-ups for the shared-report pass
- `docs/PROTOCOL_MATRIX.md:58` still says that a client CHILD SA rekey "offers the IKE SA's group with KEi". It now offers every supported group, with the KEi group first. The live rows can move from "unverified live" to verified, with the run ids above. This file is outside this pass.
- `CHANGELOG.md` needs a line for the rekey offer fix. That file is also outside this pass.

### Unresolved questions
- None blocking.
