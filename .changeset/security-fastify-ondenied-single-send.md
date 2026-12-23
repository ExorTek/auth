---
'@exortek/security': patch
---

Fastify: when a rate-limit `onDenied` callback sends its own response, the adapter no longer sends the default 429 on top of it. It took the response as unsent while an `onSend` hook was still holding it, sent a second time, and the two sends raced; with a slow `onSend` hook the loser threw outside any promise chain and the process exited on the first client over its limit. The adapter now records a send as soon as it starts.
