---
"@exortek/opaque": major
---

Released as a major version. Changes filed as minor since 2.0.0 break existing callers: `verify` resolves `{ valid: false, reason: 'store_unavailable' }` instead of rejecting, `create` and `revoke` throw `STORE_ERROR`, a full `memoryStore` throws `STORE_FULL` instead of evicting a live token, and `create` refuses a non-positive `expiresIn`.

This version depends on `@exortek/crypto` 3.x. An application that also imports `@exortek/crypto` 2.x directly ends up with two copies, and `err instanceof CryptoError` does not match across them: upgrade crypto in the same step. Upgrade notes: https://auth.memet.dev/opaque/upgrading
