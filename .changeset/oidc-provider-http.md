---
'@exortek/oidc': minor
---

**Behaviour change.** `idTokenHintMaxAge` now defaults to `'1d'` (was `'30d'`): an old id_token no longer works as a logout capability for a month. Raise it explicitly if your clients log out with hints older than a day.

UserInfo now answers `POST` as well as `GET` (OIDC Core §5.3.1) and returns `405` with `Allow` for other methods. New `userinfo.cors` (an array of exact origins) adds `Access-Control-Allow-Origin` / `Vary: Origin` for SPA callers and routes the `OPTIONS` preflight; without it no CORS header is sent. The Express and Fastify adapters now turn a throwing handler into a generic `500 server_error` instead of an unhandled rejection. `createProvider({ server })` claims `/.well-known/openid-configuration` so the server's own adapter stops serving a second, different document.
