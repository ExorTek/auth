---
'@exortek/session': minor
'@exortek/apikey': minor
'@exortek/challenge': minor
---

Aliases that line the store packages up with each other; nothing is renamed or removed.

- `@exortek/session/stores` exports `memoryStore`, `redisStore` and `customStore`.
- `@exortek/apikey/express` and `@exortek/apikey/fastify` are the same modules as `./middleware/express` and
  `./middleware/fastify`.
- `@exortek/challenge` exports `DEFAULT_PREFIX`.
