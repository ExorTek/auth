---
'@exortek/passkey': minor
---

`registration.finish` now returns `credential.publicKeyBytes` (the raw COSE key) and `credential.publicKeyBase64Url` (the same, as a string), and `authentication.finish` accepts `credential.publicKeyBase64Url`, `publicKeyBytes`, or `publicKeyJwk` plus `algorithm`. The README recipe stored `[...publicKeyCose.entries()]` in a JSON column, which turned every `Uint8Array` into `{"0":7,…}` and made every later login fail with `PUBLIC_KEY_UNSUPPORTED`; store `publicKeyBase64Url` instead. A stored `algorithm` that disagrees with the COSE key is `UNSUPPORTED_ALGORITHM`; corrupt stored bytes are `PUBLIC_KEY_UNSUPPORTED`.

**Behaviour change.** `registration.begin` validates what it used to pass straight to the browser: `timeoutMs` (positive integer), `authenticatorSelection` fields, `excludeCredentials` entries and `supportedAlgorithms`. An algorithm id outside the supported COSE table (or an empty list) now throws `INVALID_ARGUMENT` instead of being offered to the authenticator. Duplicate `hints` and algorithms are dropped. `attestation: 'indirect'` is still refused.
