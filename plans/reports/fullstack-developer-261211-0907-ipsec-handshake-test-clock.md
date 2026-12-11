# vpn-ipsec paused-clock test flakes: in-flight link and closed-client receives

Date: 2026-12-11. Branch `test/ipsec-handshake-paused-clock`, based on `feat/m7-ipsec-initiator-rekey` (PR #35).

## Outcome

The handshake, engine and driver tests no longer let tokio's paused clock advance while a
loopback datagram between the client and the scripted gateway is in flight, and the
scripted peers treat a closed client socket as "no datagram" instead of a harness error.
No assertion was loosened; `attempts == 1` stays. Production timing is unchanged.

## Causes

1. **Client timers fired by loopback delivery time** (handshake, engine and driver tests).
   With `start_paused`, the clock jumps to the next timer whenever every task waits. A task
   blocked on a socket read counts as waiting even when a datagram for it was already sent
   but not yet delivered (macOS delivers loopback UDP asynchronously). The jump fires the
   client's retransmit, first-AUTH, liveness or rekey timers. PR #35's `within` and `QUIET`
   only protect test-side waits; these timers live in the code under test.
2. **`ConnectionRefused` in `Peer::recv`** (`driver::tests::a_declined_child_rekey_...`).
   After the driver ends the tunnel its socket closes; the next datagram the peer sends to it
   returns an ICMP port unreachable, which a connected UDP socket reports on the next receive
   (ECONNREFUSED on macOS and Linux, WSAECONNRESET on Windows). `Peer::recv` unwrapped it.
3. **`a_rekey_of_an_unknown_or_replaced_child_sa_is_refused` at main's driver/tests.rs:189.**
   That line is `recv_response`'s `.expect("a response")`: a 1 s virtual receive timeout
   that ran out before loopback delivered the client's response. It is the paused-clock race
   in a test-side wait that PR #35's `within` fixes (main does not have it yet). The link
   from cause 1 closes the remaining client-timer side in the driver tests too.

## Changes (three commits)

- `testing/in_flight.rs` (new, `cfg(test)`): a per-test `Link` counts datagrams sent and read
  in each direction. Every send spawns a blocking task, which inhibits auto-advance (tokio
  1.54 `BlockingSchedule`), until the other side has read that many datagrams; a datagram
  never read (to a closed socket) holds the clock at most 250 ms of real time and is then
  written off. Unit tests cover hold-until-read, write-off, failed I/O and a closed link.
- `exchange.rs`: `#[cfg(test)]` hooks after the client's sends (`send_raw`, `try_send_raw`;
  `send` now goes through `send_raw`) and reads (`recv_raw`; `recv_until` now goes through it).
  Needed because the timer-driven sends (retransmits, keepalives, rekeys, DELETEs) happen
  inside the code under test, where the harness cannot see them before they land. Non-test
  builds are unchanged apart from those two internal call-throughs.
- `handshake/tests.rs`: `serve` installs a link and reports the gateway's reads and sends
  (including held responses); receive errors are now an explicit match. Two comments that
  blamed auto-advance for loosened bounds were trimmed.
- `driver/tests.rs`: `Peer` holds a link and reports through `recv` and a new `send_raw`;
  `recv` keeps waiting past `ConnectionRefused`/`ConnectionReset` and panics on other errors.
- `testing/mod.rs`: `client_closed(&io::Error)` (explicit two-kind match) with a test that
  provokes the real error from a closed loopback socket.

## Evidence

Linux delivers loopback UDP synchronously inside `sendto`, so the original macOS failure does
not reproduce here even under contention: 30 runs of `handshake::tests` with 6 busy loops on
4 cores and `--test-threads=16` before the fix: 0 failures. To reproduce, a temporary,
uncommitted patch delayed each scripted-gateway receive and send by 2 ms of real time without
holding the clock (a plain thread waking a oneshot), which models asynchronous delivery.

| Run (6 busy loops, `--test-threads=16`) | Result |
|---|---|
| Before, emulated 2 ms, `one_loss_on_each_exchange_still_connects`, 10x | 10/10 failed |
| Before, emulated 2 ms, `handshake::tests` once | 12 tests failed |
| Before, emulated 2 ms, `engine::tests` once | 11 of 17 failed |
| PR #35 `within` only, emulated 2 ms, `driver::tests` once | 19 of 41 failed |
| After, emulated 2 ms, `handshake` + `engine`, 30x | 0 failures |
| After, no emulation, `handshake` + `engine`, 30x | 0 failures |
| After, emulated 2 ms, `driver` + `handshake` + `engine` + `testing`, 30x | 0 failures |
| After, no emulation, `driver` + `handshake` + `engine` + `testing`, 30x | 0 failures |

The emulation is harsher than CI (every hop is late), so before the fix it mostly ends in
timeouts rather than the exact `attempts == 2`; the mechanism is the same.

## Notes

- PR is opened against `main` while PR #35 is still open, so its diff includes PR #35's
  commits until that merges.
- `within`/`LOOPBACK_GRACE` in the driver tests are kept: verified by PR #35 and still the
  guard for waits on the netstack channel; the link makes them mostly redundant.

## Unresolved questions

None.
