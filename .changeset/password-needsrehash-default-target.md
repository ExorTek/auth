---
'@exortek/password': minor
---

`needsRehash(stored)` without `options.target` now keeps the stored hash's own algorithm and only compares parameters against the current defaults. Before, the target silently defaulted to `'scrypt'`, so every argon2id, bcrypt or PBKDF2 user was flagged on every login (and re-hashing with scrypt quietly migrated them away). Pass `{ target }` to plan a cross-algorithm migration.
