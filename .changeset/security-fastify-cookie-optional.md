---
'@exortek/security': minor
---

The Fastify adapter no longer requires `@fastify/cookie` for CSRF. Without the plugin it reads the `Cookie` header and
appends its own `Set-Cookie`; with the plugin registered nothing changes. `@fastify/cookie`, `ioredis` and `redis` are now
declared as optional peer dependencies.
