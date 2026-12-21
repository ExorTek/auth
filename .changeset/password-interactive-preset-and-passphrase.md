---
'@exortek/password': minor
---

**Behaviour change.** `presets.interactive` uses argon2id `timeCost: 3` and scrypt `p: 3`, the OWASP equivalents of the default parameters at lower memory (it had 2 and 1). `passphrase()` defaults to 8 words (64 bits) instead of 6 (48 bits). Existing hashes still verify; `needsRehash` with the preset's params flags old ones.
