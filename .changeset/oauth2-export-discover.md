---
'@exortek/oauth2': minor
'@exortek/oidc': patch
---

`@exortek/oauth2` exports `discover(issuer, { ttl, timeout, fetchImpl })`. Its cache now holds at most 100 issuers.

`@exortek/oidc/client` uses it for `endSessionUrl` instead of fetching the discovery document a second time. The
document must now also carry `authorization_endpoint` and `token_endpoint`, as the login flow already requires.
