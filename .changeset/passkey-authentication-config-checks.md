---
'@exortek/passkey': patch
---

`authentication.finish` now rejects a missing `expectedRpId` / `expectedOrigin`
or a non-string `challengeToken` with `INVALID_ARGUMENT` before it consumes the
single-use challenge, as `registration.finish` already did.
`authentication.begin` rejects a `timeoutMs` that is not a positive integer.
