---
'@exortek/jws': patch
---

`signJson` now throws `INVALID_ARGUMENT` when a signer asks for `b64: false`. RFC 7797 unencoded payloads are compact-only here, and `verifyJson` already refuses them, but `signJson` used to ignore the flag and emit an ordinary base64url JWS.
