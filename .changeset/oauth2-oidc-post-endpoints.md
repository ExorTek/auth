---
'@exortek/oauth2': minor
'@exortek/oidc': minor
---

The adapters now mount `/authorize` and `/end_session` for a form-encoded `POST` as well as `GET` (RFC 6749 §3.1, OIDC
Core §3.1.2.1, RP-Initiated Logout §2). `POST` needs a form body parser: `express.urlencoded()` on Express,
`@fastify/formbody` on Fastify.

If your app registers its own `POST` route on either path next to `mountOAuth2Server`, `oauth2ServerPlugin`,
`mountOidcProvider` or `oidcProviderPlugin`, the two now collide: move yours to another path.
