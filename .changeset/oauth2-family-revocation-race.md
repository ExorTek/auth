---
"@exortek/oauth2": patch
---

A refresh token written while its family was being revoked is now refused. Burning a family (reuse detection, a replayed code, `/revoke`) used to list the family's refresh tokens, flag each, and deny-list the family id last, while the refresh grant and `/introspect` looked only at the presented token's own flags. A successor written by an overlapping rotation, or the first refresh token of an overlapping code redemption, stayed valid, so a thief refreshing in a loop survived reuse detection and `/revoke` on the Redis stores.

The family id is now deny-listed first and checked by the refresh grant and `/introspect`. `createRedisRefreshStore` also writes a family marker before it flags the members, and `get` reads every token of a marked family as revoked, so the guarantee holds when only the refresh store is shared across nodes. `RefreshStore.revokeFamily` takes the remaining family lifetime as an optional second argument (`ttlMs`); custom stores may ignore it. The Redis refresh store's `get` costs one more `GET`.
