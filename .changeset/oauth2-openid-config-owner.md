---
'@exortek/oauth2': minor
---

The Express and Fastify server adapters no longer register `/.well-known/openid-configuration` when an `@exortek/oidc` provider built with `createProvider({ server })` owns it, so a single document is served. A new `openidConfiguration` option (`mountOAuth2Server(app, server, { openidConfiguration })`, and the Fastify plugin option) forces the route on or off.
