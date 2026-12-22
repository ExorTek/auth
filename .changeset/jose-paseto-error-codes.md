---
'@exortek/paseto': major
'@exortek/auth': major
---

Error codes now use the names `@exortek/jwt` uses.

| Before | After |
| --- | --- |
| `SIGNATURE_INVALID` | `INVALID_SIGNATURE` |
| `NOT_YET_VALID` | `TOKEN_NOT_YET_VALID` |
| `CLAIM_MISMATCH` (issuer) | `INVALID_ISSUER` |
| `CLAIM_MISMATCH` (subject) | `INVALID_SUBJECT` |
| `CLAIM_MISMATCH` (audience) | `INVALID_AUDIENCE` |

Migration: `ErrorCode.SIGNATURE_INVALID` and `ErrorCode.NOT_YET_VALID` keep
working as deprecated aliases, but comparisons against the old strings must use
the new ones. Branches on `CLAIM_MISMATCH` for `iss` / `sub` / `aud` must move
to the three new codes. `CLAIM_MISMATCH` is still raised for a missing `exp` or
`iat`, a `maxAge` failure, and claims required from a non-object payload.
