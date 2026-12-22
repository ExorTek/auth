---
'@exortek/oidc': major
'@exortek/auth': major
---

**Breaking:** `@exortek/oidc/provider/fastify` no longer exports `adapt`; it was an internal helper of the plugin.

Register `oidcProviderPlugin` (with `basePath` if needed) instead of adapting handlers yourself. For a single custom route, call the handler directly: `const out = await provider.userinfoHandler()({ method: request.method, url: request.url, headers: request.headers, query: request.query, body: request.body })`, then `reply.status(out.status).headers(out.headers).send(out.body)`.
