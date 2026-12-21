---
'@exortek/jwt': minor
---

`@exortek/jwt/stores` now exports `createMemoryStore` and `createRedisStore` directly, matching `@exortek/paseto/stores`. The `RedisConfig` type also lists the `dialect` option (`'ioredis' | 'node-redis'`) that the Redis store already accepted.
