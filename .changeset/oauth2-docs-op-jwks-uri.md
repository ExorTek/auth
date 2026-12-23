---
"@exortek/oauth2": patch
---

Docs: the README's OpenID Provider sample passes `jwksUri`, which `createServer` requires with `oidc.idToken` (it threw `an OpenID Provider (oidc.idToken) requires jwksUri`). The README also says the server does not serve that document and points to `createProvider({ jwks })` from `@exortek/oidc/provider` to publish the key.
