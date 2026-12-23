---
"@exortek/jwk": patch
"@exortek/jws": patch
"@exortek/otp": patch
"@exortek/passkey": patch
---

The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
