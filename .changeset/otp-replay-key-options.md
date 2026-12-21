---
'@exortek/otp': patch
---

Fix `verifyTotp` with `options.replay` rejecting a valid code with `INVALID_SECRET` when `minSecretBytes` was lowered below the default or a non-default `encoding` was set. The replay key derivation decoded the secret without those options; it now receives the same `encoding` and `minSecretBytes` as the verify itself.
