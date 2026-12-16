# FortiSSL opt-in recovery: scripted TLS evidence

The experimental library API `VpnClient::connect_fortissl_rebinding` has no CLI
or profile integration. Ordinary `VpnClient::connect` and the
`ConnectConfig::supports_rebinding` flag keep their existing behavior; callers
must choose this separate method and supply an initial `FortiSslAuth::Cookie`.

```rust,ignore
let session = client
    .connect_fortissl_rebinding(config_with_authorized_cookie, options, move || {
        let credentials = credentials.clone();
        async move { credentials.obtain_fresh_authorized_cookie().await }
    })
    .await?;
```

The async function returns `Option<FortiSslCookie>`. It must obtain a newly
authorized cookie for exactly the configured gateway, or return `None` to
decline. The initial cookie is consumed once; subsequent attempts never hold
or retry it. Session-keyed fingerprints reject all previously supplied cookies,
up to a hard cap of 64 attempts' credentials including the initial one. No
raw cookie is retained for replay. A missing/late callback response, invalid
cookie, TLS verification failure or explicit gateway refusal ends recovery.
Cancellation drops the provider future. The engine does not perform an
unattended password/OTP, push or SAML/browser login and never logs out
application-owned cookies.

Only abrupt transport errors and the existing liveness timeout can trigger
a replacement. Authenticated TLS close, PPP Terminate or renegotiation,
gateway idle/auth expiry and HTTP refusals are terminal. Every connection uses
fresh verified TLS 1.2/1.3 without resumption and the same gateway address
specification, expected server name, configured CA and optional client
certificate. DNS resolution still works normally for a gateway configured by
hostname; configure a literal gateway address if the dial target itself must
stay fixed. Only IPv4 inside the tunnel is supported. The core session compares
the complete negotiated addresses, routes, DNS and MTU before publishing a
replacement. Old sockets fail closed; reopen on the new generation.

Verification on Linux with the in-repo TLS peer bound to an ephemeral loopback
port:

```sh
cargo test --locked --offline -p vpn-fortissl --lib
cargo test --locked --offline -p vpn-client-rs --no-default-features \
  --features fortissl --test fortissl_offline
```

The public-client suite checks UDP echo before and after an abrupt disconnect
on the same session, old socket retirement, duplicate/invalid/declined/refused
cookies, changed CA and split routes, authenticated PPP/TLS close, configured
idle/auth expiry, cancellation during provider wait and preservation of the
one-shot authentication paths.

**Licensed FortiGate/FortiOS, real identity providers, and negotiated settings
against a vendor device were not tested.** This is scripted compatibility and
lifecycle evidence, not FortiGate interop or proof a deployment's policy allows
session recovery.
