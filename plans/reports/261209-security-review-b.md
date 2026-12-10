# Security review, area B: profiles and local surfaces

Agent review on 2026-12-09 of profile parsing, key path resolution, the Unix permission checks, the Windows ACL module (the only `unsafe` code) and the SAML localhost listener. The fixes are in PR #9 (`feat/m5-windows-acl`); a fresh agent re-reviewed them and found one bypass, which was then fixed.

## Findings and dispositions

| Severity | Finding | Disposition |
| --- | --- | --- |
| Medium | Key paths from a profile reached Windows file APIs unfiltered, so a shared profile could leak NTLM credentials to a share or let a named-pipe server impersonate the user | Fixed by user decision: UNC, device, `\\?\` and `\??\` key paths are refused, and opens use identification-level impersonation. The re-review found a `\??\` bypass and an unchecked pre-open, both fixed. Tests `windows_network_and_device_key_paths_are_refused`, `windows_key_paths_to_shares_and_devices_are_refused_from_any_directory` |
| Medium | Unix checks ignored the file owner | Fixed by user decision: the owner must be the current user or root; test `only_the_current_user_and_root_are_trusted_owners` |
| Low | Unix profile check and read were separate path lookups with no file-type check | Fixed: one non-blocking handle is checked and read; test `profile_rejects_fifo_profile_without_blocking` |
| Low | No size limit on profile or key file reads | Fixed: 64 KiB and 127 bytes; tests `profile_rejects_oversized_profile`, `profile_rejects_oversized_key_file` |
| Low | The key-file open could block on a FIFO swapped in after the check | Fixed: non-blocking open without following links |
| Low | A write handle opened while the ACL was loose outlived the check | Fixed on Windows with read-only sharing; test `windows_key_file_with_an_open_write_handle_is_refused`. Unix has no equivalent and records it as a known limit (row 35) |
| Low | Any local user can deny the SAML listener by holding its 16 slots or queueing fake ids | Documented as a known limit (row 55) |
| Low | Row 55 claims size, read-time and connection limits that no test checks | Row 55 now marks them `unverified` |
| Medium (re-review) | A symlink in an intermediate folder can still lead a drive path to a share on Windows | Documented as a known limit; creating one needs Developer Mode or the symlink privilege |

## Open questions

- Whether the Windows CLI or proxy is expected to run elevated, which would raise the stakes of the key-path rules.
- No integration test covers a foreign Unix owner, because it needs a second user id; the rule is unit-tested.
