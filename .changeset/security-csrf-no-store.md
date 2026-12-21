---
'@exortek/security': patch
---

CSRF middleware (express and fastify) now adds `Cache-Control: private, no-store` to any response that sets the CSRF cookie, so a shared cache cannot replay one visitor's token to another. A `Cache-Control` the app already set is left untouched.
