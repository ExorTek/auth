---
"@exortek/apikey": major
---

Close gaps in the key lifecycle: turning peppers on no longer locks out existing keys, a revocation is reported to one caller only, scopes are validated, list rows no longer carry the storage hash, and a store outage is no longer labelled as a bad key.

**Breaking changes**

- **Breaking:** `createApiKey` validates `scopes`: each scope must match `/^[A-Za-z0-9_.*:-]{1,128}$/` and a key holds at most 64 scopes, else `INVALID_ARGUMENT`. Scopes with `/`, spaces or control characters, empty scopes and longer lists used to be stored as-is.
- **Breaking:** `listApiKeys` rows no longer include the storage `hash`. Pass `includeHash: true` for a migration or export job.
- **Behaviour change:** on a store outage the Express and Fastify middleware answer `503 { error: 'service_unavailable', reason: 'store_unavailable' }` instead of `{ error: 'invalid_api_key', … }`, still without a `WWW-Authenticate` header.
- **Behaviour change:** with `peppers` set, a key whose record has no `pepperVersion` (minted before peppers were turned on) is also checked against its unpeppered hash. A match verifies with `needsRehash: true`, and `rehashApiKey` now accepts it and moves it to the newest pepper. Such keys used to fail with `bad_secret`.
- **Behaviour change:** the Redis store's `revoke` claims the revocation tombstone with `SET NX` first, so of concurrent `revokeApiKey` calls exactly one returns `true`, and `revokeAllForUser` counts each key once. Every concurrent caller used to get `true`. Only the winner patches the record, through the compare-and-set update.

**Fixes**

- The memory store's `update` copies the patch, so arrays and objects the caller passed in (`scopes`, `metadata`) are no longer shared with the stored record.
- A `peppers` array is validated and copied once per array instead of on every call; replacing or adding a pepper in place is still picked up.
