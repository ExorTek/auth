---
'@exortek/security': patch
---

Fastify: a request refused by `csrfPlugin`, `rateLimitPlugin`, `corsPlugin` or `securityPlugin` now stops there. The hooks sent the 403 / 429 but did not return the reply, so Fastify went on to the route handler whenever an `onSend` hook (a session save, compression, an audit write) was still holding the response. The client saw the refusal while the handler ran: a cross-site POST without a CSRF token changed state, a client over its rate limit reached the limited handler, and a refused cross-origin request executed. Upgrade if you use the Fastify plugins.
