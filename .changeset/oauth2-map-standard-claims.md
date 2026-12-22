---
'@exortek/oauth2': minor
'@exortek/oidc': patch
---

`@exortek/oauth2` exports `mapStandardClaims`, the `mapUser` for providers that return the registered OIDC claims.
`@exortek/oidc/client` uses it instead of its own copy.
