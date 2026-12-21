---
'@exortek/apikey': patch
'@exortek/challenge': patch
'@exortek/magic-link': patch
'@exortek/opaque': patch
---

Declare `ioredis` and `redis` as optional peer dependencies (the Redis stores accept either client) and export `./package.json`, matching `@exortek/session` and `@exortek/paseto`.
