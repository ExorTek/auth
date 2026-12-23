---
'@exortek/oauth2': patch
'@exortek/oidc': patch
---

Fastify: the authorization server routes (`oauth2ServerPlugin`, `oauth2Handlers`) and the OpenID Provider routes (`oidcProviderPlugin`) now return the reply they send. Without it, an `onSend` hook that awaits I/O made Fastify send each response a second time: the client got the first one, but every request logged a 500 "Cannot write headers after they are sent" and a "Reply was already sent" warning, and the `onSend` and `onError` hooks ran twice.
