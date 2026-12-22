---
'@exortek/oauth2': patch
---

The Redis auth-code, PAR, device and revocation stores now reject a missing or non-Redis client with `INVALID_ARGUMENT` when they are created, instead of failing with a `TypeError` or on first use.
