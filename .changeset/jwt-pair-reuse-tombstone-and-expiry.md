---
'@exortek/jwt': minor
---

Security: refresh-family revocation is now sticky, and access tokens always expire.

- `tokenPair.rotate()` writes a `fam-revoked:<familyId>` tombstone before revoking a family on reuse, and checks it before and after minting the child token. Previously a concurrent replay revoked the family but the rotation that was still in flight added its new refresh token afterwards, so a token in a "revoked" family kept rotating. Memory stores count the tombstone in `size()`; do not run the registry on an `lru`/`maxSize` store that can evict it.
- `tokenPair.create()` and `rotate()` now throw `INVALID_ARGUMENT` when `access.expiresIn` is missing. Previously the access token was signed without `exp` (never expiring) while `accessExpiresAt` reported the current time. There is no opt-out. `accessExpiresAt` now comes from the signed token's `exp`.
