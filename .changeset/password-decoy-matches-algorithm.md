---
'@exortek/password': minor
---

`constantTimeVerify` now accepts `options.decoy` (`{ algorithm, params }` or a ready hash) and `createDecoy(algorithm, params)` pre-mints a cached decoy, so unknown users cost what your real hashes cost.

Security: the decoy used to be scrypt at default parameters whatever you stored, so with argon2id or bcrypt the "unknown user" path was measurably faster or slower and revealed which accounts exist. A stored value that is non-empty but not a recognised hash (a `!`-locked or legacy row) used to return after about 0 ms; it now runs the decoy too. Without `options.decoy` the scrypt default is kept for compatibility and a one-time `EXORTEK_PASSWORD_DECOY` process warning explains the mismatch. Pass `decoy` to silence it.
