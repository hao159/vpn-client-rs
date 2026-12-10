# Security review, area A: transport and stack

Agent review on 2026-12-09 of the WireGuard driver and boringtun integration, the userspace netstack, the shared UDP error rule, the session retry rules and the loopback proxies. Every finding was checked against source or a test before it was accepted. The fixes landed with regression tests; a fresh agent re-reviewed the two High fixes from the diff alone.

## Findings and dispositions

| Severity | Finding | Disposition |
| --- | --- | --- |
| High | The WireGuard driver used its own narrow list of transient socket errors, so a spoofed ICMP error (protocol unreachable, host down, parameter problem) ended the session for good | Fixed in `fix(wireguard): keep the tunnel up on every ICMP-caused socket error`; test `icmp_caused_errors_do_not_end_the_driver` |
| High | ICMPv6 administratively prohibited arrives as `EACCES` and ended the tunnel in every UDP engine | Fixed in `fix(core): treat only EACCES as ICMP-caused, keep EPERM fatal`. The first fix also made `EPERM` transient; the re-review caught it and the rule was narrowed to the raw errno |
| Medium | A panic inside smoltcp while the stack task held its lock poisoned the lock, after which every socket call and disconnect panicked in the caller's task | Fixed in `fix(netstack): close the stack instead of spreading a panic under its lock`; test `a_panic_under_the_stack_lock_closes_sockets_instead_of_spreading`. The re-review found that the session was not told the stack had died; fixed in `fix(netstack): end the engine's packet channel when the stack closes after a panic`, and the same test now checks the channel ends. The new `netstack_ingress` fuzz target ran 30 minutes without finding a panic |
| Low | In default mode, WireGuard can report Connected after accepting a replayed old handshake initiation | Documented as a known limit (SECURITY_MODEL row 36). No key or plaintext is exposed, and traffic recovers at the next handshake |
| Low | Some SECURITY_MODEL rows cite helper tests rather than the driver wiring, and row 36 was false for the High findings | Row 36 rewritten; row 25 now says the wiring is `unverified` end to end; row 26 names the netstack fuzz target |
| Low | A peer that keeps acknowledging can hold released TCP sockets in FIN-WAIT, up to `max_sockets` | Documented as a known limit (row 27); memory stays bounded |
| Low | The proxy has no idle timeout, and on Windows its listener does not set `SO_EXCLUSIVEADDRUSE` | Documented as known limits (row 31) |

## Open questions

- Whether a smoltcp panic is reachable from peer input at the pinned revision; handed to the human review.
- Which errors Windows reports on a connected UDP socket after ICMP errors; no Windows host was available.
