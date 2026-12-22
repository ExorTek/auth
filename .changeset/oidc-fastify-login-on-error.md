---
'@exortek/oidc': minor
---

`oidcLoginPlugin` accepts `onError({ request, reply, error })` for failed logins, as the Express adapter already does. Without it errors still reach Fastify's error handler.
