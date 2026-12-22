---
'@exortek/security': minor
---

CSRF middleware accepts `mode: 'session'` with `getSessionId(req)`: the token is derived from the session id
(`generateForSession`), no CSRF cookie is set, and Fastify does not need `@fastify/cookie` in that mode.
