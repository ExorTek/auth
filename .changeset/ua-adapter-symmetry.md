---
'@exortek/ua': minor
'@exortek/auth': minor
---

The UA middleware accepts `attach` for the request property, as the other adapters do; `property` still works. The
Express bot guard is also exported as `./middleware/bot-guard/express` (`./middleware/bot-guard` stays), and both
Fastify plugins declare `fastify: '>=4'`.
