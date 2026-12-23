---
"@exortek/oauth2": minor
---

**Breaking for servers that relied on unbounded pushed authorization requests: PAR now limits what it stores and how much one client may push.**

The PAR endpoint used to keep every form field of a push for the PAR lifetime (90 s by default). A public client authenticates with its `client_id` alone and the route is mounted on every server, so any caller could run a default server out of memory within seconds, or fill the shared store so that every other client got a 503.

- Only the authorization request parameters that `/authorize` reads are stored; other fields are dropped.
- `security.par.maxRequestBytes` (default `16384`, counted as UTF-8) caps the stored parameters of one push; a larger push is refused with `invalid_request`.
- `security.par.maxPerClient` (default `100`) caps the pushes of one client within one PAR lifetime; further pushes answer `429 temporarily_unavailable` with `Retry-After`. The count lives in `stores.attempts` (`par:<clientId>`), so a multi-node deployment should share that store.

A push larger than 16 kB, or a client that pushes more than 100 requests within the PAR lifetime, is now refused unless the option is raised. On a bare `node:http` mount, limit the request body yourself.
