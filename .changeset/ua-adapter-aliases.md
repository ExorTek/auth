---
"@exortek/ua": minor
"@exortek/auth": minor
---

`@exortek/ua` exports its Express and Fastify adapters as `@exortek/ua/express` and `@exortek/ua/fastify`, next to the existing `./middleware/express` and `./middleware/fastify` paths, as `@exortek/apikey` does. The umbrella forwards them as `@exortek/auth/ua/express` and `@exortek/auth/ua/fastify`.

The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
