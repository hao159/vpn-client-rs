# Security review, area C: certificates and cryptographic glue

Agent review on 2026-12-09 of the OpenVPN server verifier, the IKEv2 gateway verifier and credential firewall, the FortiGate legacy AUTH adapters, the AES-CBC/HMAC encrypt-then-MAC construction and the `fortigate_compat` boundary. The verifiers, the credential firewall, the GCM nonces, the replay windows and the compat boundary were found correct, and their named tests pass.

## Findings and dispositions

| Severity | Finding | Disposition |
| --- | --- | --- |
| Medium | OpenVPN accepts any server the configured CA certified unless `verify_x509_name` is set | Kept optional by user decision, as in openvpn. The engine logs a warning when it is unset, and row 37 records the known limit |
| Low | Row 42 overstated the IKEv2 identity rule | Corrected to state the subject-DN rule and cite its tests |
| Low | Row 58 ("no custom crypto") was incomplete for `fortigate_compat` | Corrected to list the hand-written constructions and the crates they rely on |
| Low | The RSA-1024 refusal test could not tell "key too small" from "bad signature" | Fixed with a positive control; test `the_1024_bit_signature_is_valid_and_only_its_key_size_is_refused` |
| Low | The credential-firewall test covered only AUTH failures, not certificate failures | Fixed; test `a_same_ca_certificate_for_another_server_gets_no_eap_response` |

## Recorded as known limits

- Neither verifier checks revocation (rows 37 and 42).
- IKEv2 accepts a wildcard DNS name in the gateway certificate, within the configured CA (row 42).
- OpenVPN over TLS 1.2 sends the client certificate in the clear (row 37).

## Open questions

- With `fortigate_compat`, an on-path attacker can strip the first proposal so EAP runs under AES-CBC/HMAC-SHA2; the gateway detects the tampering only when it checks the client's AUTH. Handed to the human review.
