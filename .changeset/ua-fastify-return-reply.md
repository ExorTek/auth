---
'@exortek/ua': patch
---

Fastify: a bot denied by `uaPlugin` (`onBot` returning `true`) now stops the request. The hook sent the 403 but did not return the reply, so Fastify went on to the route handler whenever an `onSend` hook was still holding the response: the bot saw the refusal while the handler ran. `botGuardPlugin` was not affected.
