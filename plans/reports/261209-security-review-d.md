# Security review, area D: parsers and session state

Agent review on 2026-12-09 of the IKE, EAP and ESP parsers, the OpenVPN wire, push and control code, the Fortinet SSL VPN HTTP, XML, framing and PPP code, and cookie handling with logout on failure. It ran after the 30-minute fuzz campaign over every target (`261209-fuzz-campaign.md`), which found nothing, so it focused on logic and state errors. A fresh agent re-reviewed the fixes from the diff alone.

## Findings and dispositions

| Severity | Finding | Disposition |
| --- | --- | --- |
| Medium | A forged failure before the server authenticated (a ServerHello or certificate chain in OpenVPN, an IKE_AUTH refusal in IKEv2) ended the session as terminal `Rejected`, so an on-path attacker could stop every retry. SECURITY_MODEL row 45 claimed the opposite for IKEv2 | Fixed by user decision in `fix(openvpn,ipsec): keep handshake failures before server authentication retryable`; a misconfigured server still ends the session when the retry budget is spent. Tests `server_from_other_ca_is_refused_and_retryable`, `tls12_server_without_ems_is_refused_and_retryable`, `refusal_before_the_gateway_authenticates_restarts_and_stays_retryable` |
| Low | A replayed copy of the gateway's last IKE request reset the IPsec liveness timer, hiding a dead tunnel | Fixed in `fix(ipsec): do not count a replayed gateway request as liveness`; test `a_replayed_gateway_request_does_not_postpone_the_liveness_check`. The re-review found the same effect with held-back ESP packets, because the ESP replay window has no age limit; documented as a known limit (row 46) |
| Low | Some failed or cancelled attempts leave the gateway session open until its own timeout: a Fortinet cookie set by a redirect or during the SAML farewell wait, and an authenticated IKE SA after a cancel or a non-final EAP timeout | Documented as known limits (rows 45 and 56). No copy of the credential stays in the client |
| Low | The SSL VPN HTTP reader re-parses the whole buffer after every read | Documented as a known limit (row 56); bounded by the 64 KiB cap and the connect deadline |
| Low | Buffers holding secrets were missing from the Zeroization section | Section corrected: the HTTP response buffer, the OpenVPN control plaintext and the encoded EAP responses are not wiped |

## Fuzz coverage gaps

- `openvpn_control` cannot get past the TLS handshake, so the control phases after it are not fuzzed.
- `ike_auth_reply` cannot get past the gateway signature, so configuration replies and selector parsing are not fuzzed.
- `ppp_control` feeds one packet to a fresh link, so IPCP and the later PPP states are not fuzzed.
- The incremental HTTP read loop, the driver loops and the SAML listener's concurrency are not fuzzed.

## Open questions

- Whether FortiGate's SAML `auth_id` endpoint answers with a cookie-setting redirect, which decides how often the redirect case above happens.
