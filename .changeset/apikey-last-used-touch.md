---
"@exortek/apikey": minor
---

`updateLastUsed` no longer rewrites the whole key record, and is throttled.

With `updateLastUsed: true`, every successful verify used to call `store.update(id, { lastUsedAt })`. On Redis that reads the record and writes the whole JSON back, so a write landing in between was lost. A scope an operator had just removed came back, and a rehash to the newest pepper was reverted, so the key stopped verifying once the old pepper was dropped.

- Stores gain an optional `touch(id, at)`. The Redis store writes `lastUsedAt` to its own `<keyPrefix>lu:<id>` key and merges it into the record on every read, in the `MGET` it already sends. The memory store updates the one field. `verifyApiKey` uses `touch()` when the store has it, and `update()` otherwise.
- **Behaviour change:** new option `lastUsedThrottleMs` (default `60000`, also accepted by the middleware) skips the write while the stored `lastUsedAt` is younger than that. `lastUsedAt` is now accurate to a minute by default; pass `0` to write on every verify as before.
