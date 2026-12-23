---
"@exortek/oidc": patch
---

Type the relying-party callback result and the login adapters' callbacks. `client.handleCallback()` declared `user` as `object` and `warnings` as `object[]`, and the Express / Fastify `onSuccess` received `ctx: object`, so the documented `onSuccess: ({ res, user, claims }) => …` did not compile under `strict`. `handleCallback()` now resolves to the exported `OidcCallbackResult` (with the oauth2 `NormalizedUser` and `Warning` types); `onSuccess` receives it together with `req` / `res` (Express) or `request` / `reply` (Fastify). No runtime change.
