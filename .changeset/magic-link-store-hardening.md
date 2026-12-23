---
"@exortek/magic-link": major
---

Cap pending links per email by default, check store replies and addresses strictly, add an `acceptLegacy` switch, and cut Redis round trips.

**Breaking changes**

- **Behaviour change:** `createMagicLink` keeps at most 5 pending links per email when the store implements `listByEmail` (the memory and Redis stores do), revoking the oldest beyond the cap. Pass `maxPendingPerEmail: Infinity` to keep every link. A store without `listByEmail` gets no cap unless one is set.
- **Behaviour change:** `memoryStore`'s `maxRateKeys` defaults to `maxRecords` (100,000) instead of 10,000. When the counter table is full, the least used counter under its cap is evicted first, so throwaway addresses no longer reset a counter that sits at its cap. Under key pressure the cap stays best effort.
- **Breaking:** an email with a control character (C0 or C1), `<`, `>` or `"` is refused with `INVALID_ARGUMENT`, quoted local parts included.
- **Breaking:** `verifyMagicLink` reads only `true` or `1` from `store.consume()` as "consumed by this call"; `false`, `0` and `null` mean already consumed, and any other reply (a driver's `'OK'`, a row object) throws `STORE_ERROR` instead of being taken as success.
- **Behaviour change:** with `consume: true`, `verifyMagicLink` calls the new optional `store.getAndConsume(id)` when the store has it, instead of `getById` then `consume`. A custom store spread from a built-in one that overrides `consume` must also override or drop `getAndConsume`. A reply of the wrong shape throws `STORE_ERROR`. A row whose email no longer matches the token's email hash is consumed on this path while it is reported as `email_binding_mismatch`.
- **Breaking:** on Redis, `put` and `revokeByEmail` each run one script over keys in several hash slots, which Redis Cluster refuses with `CROSSSLOT` (`listByEmail` already read across slots). Use a single instance or a primary with replicas.

**Features**

- `verifyMagicLink` takes `acceptLegacy` (default `true`). With `false` the raw secret is never tried, so `mlink_v1` links and pre-v2 custom-prefix links fail with `bad_signature`. Set it once `maxExpiresIn` has passed since the upgrade; the default becomes `false` in the next major.
- The memory and Redis stores implement `getAndConsume(id)`: it consumes the record atomically and returns it as it was before the call, with `consumed: true` when this call consumed it.

**Performance**

- Redis store: `put` is one script (record, index entry, index expiry) instead of three commands; a consuming verify is one script instead of `GET` plus a script; `revokeByEmail` is two `SMEMBERS` sent together plus one script for every link, instead of one awaited script per link. `createMagicLink` lists an email's links alongside the write and sends the revocations of older links together.
- The derived signing and email-hash sub-keys are cached for the 16 most recently used secrets, keyed by the SHA-256 of the secret.
