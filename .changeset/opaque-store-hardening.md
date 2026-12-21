---
'@exortek/opaque': minor
---

`generate()` no longer treats names from `Object.prototype` as formats: `format: 'toString'` used to return the constant `"[object Object]"` and `generator: 'toString'` returned `usr_[object Undefined]`; both now throw `INVALID_ARGUMENT`.

`create` stores the absolute expiry in the record (reserved key `_exp`) and `verify` enforces it and strips it from the returned `metadata`, so a custom store that ignores `expiresIn` can no longer keep an expired token alive. An expired token still reports `{ valid: false, reason: 'not_found' }`. Records written before this change carry no `_exp` and keep working; metadata passed to `create` may not use the key `_exp`.

**Behaviour change.** `memoryStore` copies records on the way in and out (mutating a verified `metadata` no longer rewrites the stored token) and no longer evicts the oldest live token at `maxEntries`: expired entries are dropped first, and if the store is still full `set` throws `STORE_FULL` (`err.code`, HTTP 503). Callers that relied on silent FIFO eviction must raise `maxEntries` or use `redisStore`.
