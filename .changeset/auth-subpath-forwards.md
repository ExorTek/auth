---
"@exortek/auth": minor
---

Forward every leaf subpath, default exports included.

- New subpaths `@exortek/auth/apikey/express`, `@exortek/auth/apikey/fastify` and `@exortek/auth/session/stores`, which the leaf packages publish but the umbrella did not forward (`ERR_PACKAGE_PATH_NOT_EXPORTED`).
- `security/fastify`, `security/express`, `session/fastify`, `session/express`, `ua/middleware/fastify` and `ua/middleware/bot-guard/fastify` now forward the leaf's default export. `export *` never re-exports `default`, so `import plugin from '@exortek/auth/session/fastify'` failed at link time while the same line on `@exortek/session/fastify` worked.
