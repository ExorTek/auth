---
"@exortek/password": patch
---

README: `needsRehash` without `target` keeps the stored hash's own algorithm (the `scrypt` default ended in 3.0.0); password normalisation (NFKC) cannot be turned off, and the `{ normalize: false }` option it described never existed; corrected `PASSWORD_TOO_LONG` details, the bcrypt pre-hash wording and the password-history sample.
