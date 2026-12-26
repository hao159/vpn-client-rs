# Security review: revocation-list detection, IKE retries, netstack batches

**This is an AI review, not a professional audit.** The reviewer did not write the code.

- **Commits:** `020d665`, `53a4efd` and `935a4a9`, which answer `261222-2100-security-review-late-fixes.md`.
- **State:** all probes ran on `935a4a9`. Line numbers are those of that commit.
- **Method:** source reading, and throwaway tests in a worktree that is removed. "Probed" means such a test was run; "read" means source only.

## Result

There is no critical or high finding. One medium finding remains: **a supplied revocation list can still be ignored silently.** Every kind of damage in the previous report is now refused, but others still get through, and two of them can come from ordinary commands. Five low findings follow.

| # | Severity | Finding |
| --- | --- | --- |
| 1 | Medium | A list in DER or UTF-16, or with some other damage, is still dropped silently |
| 2 | Low | A certificate request beside a CA is now refused as if it were a list (new in `53a4efd`) |
| 3 | Low | A list in the client certificate of OpenVPN and FortiSSL is dropped silently |
| 4 | Low | Two refused IKE tries are retryable if the third is answered with "use group 14" |
| 5 | Low | The reason of a single refused IKE try can still be lost |
| 6 | Low | At a tunnel MTU above about 8000, one batch can overflow a UDP socket |

| Required behaviour | Met? |
| --- | --- |
| 1a. A supplied list is never ignored silently | **No** (1, 3) |
| 1b. Ordinary bundles still load | Yes, except with a certificate request (2) and two rare comments (see the notes) |
| 2a. Two refused IKE tries of three are `AuthenticationFailed`, one is retryable | Yes, with one exception (4) |
| 2b. The reason is never lost | **No** (4, 5) |
| 2c. No panic, no longer loop | Yes |
| 3. No starvation, lost wakeup or deadlock; memory bounded as documented | Yes; 6 is a loss of datagrams only |

## Findings

### 1. Medium: a list can still be ignored silently

- **Where:** `has_stray_pem` (`crates/vpn-trust/src/lib.rs:49`), `from_pem` (`:182`), and `gateway` in `crates/vpn-client/src/profile/files.rs:343`.
- **Cause:** the check looks for two signs of a list outside a block: a line that is Base64 from end to end and at least 40 characters long, or the exact text `X509 CRL`. A list that shows neither passes as a comment. The label check also skips any label that reads `CERTIFICATE` in upper case without outer blanks, while the PEM reader accepts only the exact label.
- **Evidence:** probed, with a CA and a list that revokes the server's certificate. For `ca_pem` I also verified the revoked certificate: it was **accepted** in every row marked "Ignored", and refused as `CertRevoked` with the intact list.

  | List after the CA | `ca_pem` | CA files of SSTP and EAP-TLS |
  | --- | --- | --- |
  | DER instead of PEM | Refused when read from a file: not UTF-8 (read) | **Ignored** |
  | UTF-16 without a byte order mark | **Ignored** | **Ignored** |
  | UTF-16 with a byte order mark | Refused when read from a file: not UTF-8 (read) | **Ignored** |
  | Percent-encoded, as from a web form | **Ignored** | **Ignored** |
  | Label `certificate`, `Certificate`, or `CERTIFICATE` with a blank after it | **Ignored** | Refused (`certificate` probed) |
  | Both markers lost and the lines quoted with `> ` | **Ignored** | Same check (read) |
  | Both markers lost and blanks inside the lines | **Ignored** | Same check (read) |
  | Lines of 32 characters and a marker without the exact text `X509 CRL` | **Ignored** | Same check (read) |

- **Failure scenario:** the first two rows need no editor accident.
  - Many CAs publish lists in DER. `cat ca.pem list.crl > https.pem` then gives a profile that loads without a warning and checks no revocation.
  - In Windows PowerShell 5.1, `>>` appends UTF-16 to a plain text file. `Get-Content list.pem >> ca.pem` gives the second row. I tested the resulting bytes, not PowerShell itself.
  - In both cases, someone on the path who holds the key of the revoked certificate can pose as the gateway.
- **Exploitability:** needs such a file and that key. An attacker cannot cause it from the network.
- **Not new:** these gaps existed before the three commits. The commits narrowed the problem and did not close it.
- **Fix:** three rules for text outside complete blocks. I did not test them.
  1. Refuse control characters other than tab, line feed, form feed and carriage return. That covers UTF-16, and in practice DER, and still allows comments in Latin-1.
  2. Look for a run of 40 or more Base64 characters anywhere in a line, instead of a whole line. Exempt runs of hexadecimal digits only, so that fingerprints pass. Join lines that hold only Base64, so that short lines count too.
  3. In `from_pem`, skip `mislabelled_list` only for the exact label `CERTIFICATE`.

  Rule 2 does not find lines broken up by blanks. If the owner accepts such a rest, ADR 0014 should not say "It is never ignored". A complete answer is to log or return how many lists were loaded, so that a caller who expects one can notice zero.

### 2. Low: a certificate request beside a CA is refused

- **Where:** `mislabelled_list`, `crates/vpn-trust/src/lib.rs:79`.
- **Cause:** it counts `UnsupportedCrlVersion` as a sign of a list. A certificate request also starts with a version number, so `webpki` reports exactly that error for it.
- **Evidence:** probed with a request from `openssl req -new`. `mislabelled_list` returns true and the bundle is refused with "invalid PEM certificate or certificate revocation list". The same bundle loaded at `020d665`.
- **Failure scenario:** a shared file with CA, request and list worked before the update and stops working. `holds_no_list` names `CERTIFICATE REQUEST` as a block that is ignored. The error does not name the block.
- **Exploitability:** none. It fails closed.
- **Fix:** do not run `mislabelled_list` on a block that parses as a request, or tell version 1 lists apart by their structure: after the outer sequence, a version 1 list starts with an algorithm (a sequence) and a request with an integer. Add a test with a real request.

### 3. Low: a list in the client certificate is dropped silently

- **Where:** `parse_certs` in `crates/vpn-openvpn/src/config.rs:340` and `crates/vpn-fortissl/src/config.rs:292`.
- **Cause:** the function reads only `CERTIFICATE` blocks and skips everything else without a check.
- **Evidence:** probed for OpenVPN: a chain with an intact list gives one certificate and no error. FortiSSL has the same code (read). `cert_file` of SSTP and EAP-TLS refuses such a file (read).
- **Failure scenario:** a user puts the list into the wrong one of two files. The client connects and checks no revocation.
- **Exploitability:** as in finding 1. The documentation asks for the list in the CA file, so this is a mistake of the user that nobody reports.
- **Fix:** refuse a list and stray PEM text in `parse_certs`, with an error that says where the list belongs.

### 4. Low: "use group 14" makes two refused IKE tries retryable

- **Where:** `crates/vpn-ipsec/src/handshake.rs:1433`. The branch for `MODP_NOTE` stands before the one that checks `refusal`.
- **Evidence:** probed. Two tries fail the certificate signature. The third IKE_SA_INIT is answered with `INVALID_KE_PAYLOAD` for group 14, and nothing else follows. The result is `Handshake("gateway wants KE group 14 ...")`: retryable, and without the failed signature.
- **Failure scenario:** an attacker on the path without a valid certificate forges that one reply, which is not authenticated. A recovery then continues to its limit, and each attempt discloses the username in IDi again. The user reads a wrong hint about the proposal.
- **Exploitability:** on the path only. No password leaves the client, and the limits of the recovery apply.
- **Fix:** put the branch with `refusal.is_some()` first, or add the condition `refusal.is_none()` to the `MODP_NOTE` branch.

### 5. Low: the reason of a single refusal can still be lost

- **Where:** `unproven` (`handshake.rs:1591`) and the branches with `exchange_failure` (`:1441`, `:1576`).
- **Evidence:** probed, with one failed signature and then other endings:

  | Tries | Error |
  | --- | --- |
  | Bad signature, no answer to IKE_AUTH twice | `Handshake("gateway did not answer IKE_AUTH")` |
  | `AUTHENTICATION_FAILED`, `TEMPORARY_FAILURE` twice | `Handshake("... TEMPORARY_FAILURE ...")` |
  | Bad signature, group 14 | `Handshake("gateway wants KE group 14 ...")` |
  | Bad signature, no answer to IKE_SA_INIT | Keeps the bad signature |

  A socket error after a refusal also drops the reason (read).
- **Impact:** the class of the error is right in all these rows. Only the text hides that a certificate check failed, and the same case is reported differently depending on where the gateway fell silent. The debug log still has it.
- **Fix:** in `unproven`, append the refusal to the text of `last` when both exist. For a socket error, log the refusal or append it.

### 6. Low: one batch can overflow a UDP socket at a large MTU

- **Where:** `INBOUND_BATCH` in `crates/vpn-netstack/src/stack.rs:28`, `UDP_RX_BYTES` in `udp.rs:31`.
- **Cause:** 512 KiB hold 58 full datagrams at an MTU of 9000, but a batch has 64 packets, and one more can come from `recv`. The comments say that the socket "holds several batches" and that a reader that keeps up finds room "however long a burst is". Both are wrong above an MTU of about 8000.
- **Evidence:** probed on one thread, with a reader that waits:

  | MTU | Full datagrams sent | Received |
  | --- | --- | --- |
  | 1420 | 1000 | 1000 |
  | 8100 | 1000 | 985 |
  | 8500 | 1000 | 940 |
  | 9000 | 64 | 58 |
  | 9000 | 1000 | 895 |

- **Impact:** UDP datagrams are lost in bursts. `netstack_drops` does not count them (read). An OpenVPN server can choose such an MTU. There is no security effect.
- **Fix:** end a batch also by bytes, for example after 256 KiB, or use 32 packets. Otherwise correct the two comments.

### Notes

- **Comments that are refused now:** a line with only a fingerprint in hexadecimal digits, and a comment that contains `X509 CRL`, such as `# X509 CRL of the lab`. Both loaded at `020d665` (probed). They fail closed and are rare. Rule 2 of finding 1 solves the first. For the second, require `BEGIN` or `END` in the same line.
- **Encrypted keys in the old OpenSSL form** (`Proc-Type` header) beside a CA are refused. That was so before these commits (probed).
- **The figure of 128 MiB** in SECURITY_MODEL covers received datagrams, as it says. Send buffers add up to about 18 MiB for 256 sockets at an MTU of 9000 (calculated).

## Checked and found right

**Revocation lists**

- All rows of finding 1 of the previous report are refused, before and after the CA (the committed test and own probes).
- Also refused: JSON-quoted lines, a list in one line with literal `\n`, lower-case markers, no-break spaces with normal lines, and URL-safe Base64 without markers.
- Real `openssl` output loads with the right number of lists: `x509 -text`, `crl -text`, `pkcs12` with Bag Attributes and plain or encrypted keys, CRLF, a lone CR, blanks at line ends, DH and EC parameters, a `TRUSTED CERTIFICATE`, `-modulus` output, and two CAs.
- The CA bundle of Debian (148 certificates) and one of `certifi` (118) load.
- Lists added as DER through `with_crls` are parsed one by one, and an unusable one is an error (read).
- `crl-verify` in an `.ovpn` file is refused (read). A profile with a pre-shared key refuses `ca_file` (read).

**IKE retries**

- All eight combinations of `AUTHENTICATION_FAILED` and `TEMPORARY_FAILURE` over three tries give the required class (probed).
- Two failed signatures and a silent third try, at IKE_AUTH (probed) or at IKE_SA_INIT (committed test), give `AuthenticationFailed` with the reason.
- No case ran longer than the 14 s limit of the test or used more than three tries. The loop bounds are unchanged, and no new code can panic.
- Refusals after the gateway has authenticated still take their own path and are final.

**Netstack**

- **Starvation:** under a flood of 3 s on one thread, a timer of 5 ms fired after 11 ms at worst, every send was accepted, and the reader got 73,537 of 73,600 datagrams. The rest was still queued when the stack closed.
- **Lost wakeups:** every caller uses `notify_one`, which keeps its permit during the yield. Cancellation and a closed channel are checked again after it (read).
- **Deadlock:** the lock is released before the yield (read). The stack closed at once after the flood.
- **Memory:** the receive buffer is at most 512 KiB and 256 places per socket, and `max_sockets` is checked before the allocation (read).

**Committed tests:** those of `vpn-trust` and `vpn-netstack`, the handshake tests of `vpn-ipsec` and the SSTP profile tests passed.

## Not checked

- Live servers, the lab, Docker, Windows and macOS. Windows PowerShell itself was not run.
- The other test suites, clippy, fuzz targets and throughput.
- Actual memory use of full UDP sockets; the bound was only calculated.
- The behaviour of the netstack on several threads beyond the committed tests.

## Questions for the owner

1. Finding 1: should a caller be able to see how many lists were loaded? Text checks alone cannot find every kind of damage.
2. Finding 3: should a list in the client certificate be an error? Configurations that load today would then be refused.

## What was done about it

Written by the author of the fixes, after the review.

| # | Status | Change |
| --- | --- | --- |
| 1 | Fixed, with a named rest | Control characters, Base64 words of 32 characters and more, percent-encoded markers and labels in another case are refused. ADR 0014 no longer says "never": Base64 broken up by blanks and without markers cannot be told from a comment. |
| 2 | Fixed | A request is told from a list by its structure. The test uses a real request. |
| 3 | Fixed | A list beside the client certificate is a configuration error that says where it belongs. |
| 4 | Fixed | The refusals decide before the "use group 14" note. |
| 5 | Fixed | The error text names both reasons. |
| 6 | Fixed | 600 KiB per socket, so a batch fits at an MTU of 9000. By calculation. |

Whether a caller should see how many lists were loaded stays a question for the owner.

## Second look at b72d2c3

By the reviewer who wrote the findings above, on that commit only, with the same method and limits.

**Result:** findings 2, 3, 4 and 6 are closed. Finding 1 is closed except for one case that ADR 0014 does not name (A). Finding 5 is closed except for a socket error. Some ordinary files are now refused that loaded before (B). Both new findings are low.

| # | Status | Evidence |
| --- | --- | --- |
| 1 | Closed for DER, UTF-16, percent-encoding and labels in another case; see A | Probed, in `ca_pem` and, except for the labels, in an SSTP profile |
| 2 | Closed | Probed with `openssl req -new` and `-newhdr` |
| 3 | Closed | Probed for OpenVPN and FortiSSL, with a plain list and with `openssl crl -text` output |
| 4 | Closed | Probed: two bad signatures, then group 14, give `AuthenticationFailed` with the reason |
| 5 | Closed for every ending probed | The text names both reasons. A socket error after a refusal still drops it (read, `handshake.rs:1441`). |
| 6 | Closed | Probed at an MTU of 9000: 65 of 65 and 1000 of 1000 full datagrams arrive |

### A. Low: an unsupported list under an ignored label is still dropped

- **Where:** `mislabelled_list` in `crates/vpn-trust/src/lib.rs`. Every error of `from_der` other than `UnsupportedCrlVersion` counts as "no list".
- **Evidence:** probed with an indirect list from `openssl ca -gencrl`. Under its own label it is refused as `UnsupportedIndirectCrl`. Under `PUBLIC KEY` the bundle loads with 0 lists. The CA files of SSTP and EAP-TLS refuse it (SSTP probed).
- **Impact:** needs two faults at once, a wrong label and a list that `webpki` does not support. ADR 0014 says that a list under an ignored label is refused, so this rest is not named.
- **Fix:** also count the other `Unsupported...` errors that `webpki` returns for lists, or name the case in the ADR.

### B. Low: some ordinary files are refused now

All of these fail closed. They loaded at `935a4a9` (read from the old check). Refusal now is probed.

| File | Where | Why |
| --- | --- | --- |
| Ends with Ctrl-Z (0x1A) | CA and client certificate | Counts as a byte that no text holds. `copy a.pem+b.pem c.pem` in the Windows command prompt adds this byte, so this is an ordinary way to join a CA and its list. I tested the byte, not Windows. |
| Holds a `PKCS7` block | Client certificate only | The label is unknown, so the block counts as a list. The error speaks of revocation lists. |
| Comment with a name or path of 32 or more letters, digits and slashes, such as `friendlyName: MyCompanyRootCertificateAuthority2026` or `# from /etc/ssl/private/company/vpn/gateway/ca` | CA and client certificate | Looks like Base64 |
| Comment with a SHA-256 value in Base64 and no prefix, or as `sha256//...` | CA and client certificate | Looks like Base64 |

- **Fix for the first row:** allow 0x1A at the end of the text. It should not wait, because the ADR tells users to append the list to the CA file.
- **The other rows:** a limit of 40 characters would let more names and paths through, but would miss lists with shorter lines. This is a trade-off; naming the offending line in the error would help more.

### Checked and found right

- **These still load:** `openssl x509 -text` and `crl -text`, Bag Attributes with plain and encrypted keys, CRLF, `SHA256:` fingerprints as `ssh-keygen` prints them, fingerprints in hexadecimal digits, `pin-sha256="..."`, accents in comments, the bundles of Debian (148 certificates) and `certifi` (118), and DH, EC, request and `TRUSTED CERTIFICATE` blocks.
- **Client certificate files** with a private key load for OpenVPN and FortiSSL: plain, after `-text` output, and from `pkcs12` with a plain or encrypted key. An inline `<cert>` or `<ca>` goes through the same functions (read), and the committed `.ovpn` import tests passed. I did not import such a file end to end.
- **Rest named in the ADR:** without its markers, a list is still ignored if its lines are in quotation marks, start with `>` without a blank, are shorter than 32 characters, or stand in an XML element (probed). "Text that was changed beyond that" covers these.
- **`unproven`:** all eight combinations of `AUTHENTICATION_FAILED` and `TEMPORARY_FAILURE` have the right class. "An earlier try" is always true, because a refusal clears what came before it. A gateway that wants group 14 from the start still gets that hint. No case ran past the limit of 14 s or used more than three tries.
- **Memory:** 256 sockets of 600 KiB are 150 MiB, as SECURITY_MODEL says (calculated).
- **Committed tests:** `vpn-trust`, the handshake tests of `vpn-ipsec`, the UDP tests of `vpn-netstack`, the configuration tests of OpenVPN and FortiSSL, and the profile and SSTP tests of `vpn-client-rs` passed.

**Note:** a comment that contains `X509 CRL` is still refused, as before. So is a byte order mark directly before the first certificate.

### What was done about the second look

A list is now recognised by its structure, so unsupported kinds are refused too. A Ctrl-Z at the end of a file is allowed. The error for a client certificate file no longer blames a list. ADR 0014 names the refused comments. A socket error after a refused IKE try still names only itself.
