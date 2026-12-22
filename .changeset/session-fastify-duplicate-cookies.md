---
'@exortek/session': patch
---

The Fastify plugin no longer duplicates `Set-Cookie` headers. When the reply already carried a cookie, `setSessionCookie` and `clearSessionCookie` sent the earlier cookies a second time.
