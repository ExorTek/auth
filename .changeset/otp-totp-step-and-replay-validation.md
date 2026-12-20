---
'@exortek/otp': minor
---

Add `verifyTotpDetailed`, which returns `{ valid, counter, delta }`, and `options.afterCounter` on `verifyTotp` / `verifyTotpDetailed`. Persist the matched `counter` and pass it back as `afterCounter` to reject a reused code with no shared store (RFC 6238 §5.2). `verifyTotp` still returns a boolean.

Security: replay protection stays opt-in, and the docs now say so. The replay guard hashed the secret's string spelling, so a lowercase or spaced form of the same secret got a different marker and bypassed it; it now hashes the decoded key bytes. A missing `replay.key` used to produce the literal key `otp:used:undefined:…` and is now an `INVALID_ARGUMENT` error, as is a `replay.store` without `incr`.
