---
"@exortek/otp": patch
---

README and JSDoc: the rate-limit sample gives `verifyTotp` its own replay store (it passed `throttle.store`, which does not exist, so every verify threw); `decodeSecret`, `encoding`, `minSecretBytes` and the `Buffer` returned by `generateSecret({ encoding: 'raw' })` are documented; `verifyBackupCode` is described as comparing plaintext codes, with `hashBackupCodes` / `consumeBackupCode` for hashed storage.
