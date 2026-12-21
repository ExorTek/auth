---
'@exortek/otp': minor
---

`hotp`, `verifyHotp`, `totp`, `verifyTotp` and `resynchronize` accept `encoding: 'base32' | 'hex'`. A hex secret made only of `[a-f2-7]` is also valid base32, so auto-detect derived a different key and the authenticator never matched. `generateSecret({ encoding: 'raw' })` now returns a `Buffer` (the old latin1 string was rejected by every verifier). The hex fallback of auto-detect emits a one-time process warning.
