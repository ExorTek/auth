---
'@exortek/oauth2': minor
---

`oidc.idToken.alg` must now be an asymmetric JWS algorithm. `createIdTokenSigner` (and so `createServer`) throws `INVALID_ARGUMENT` at construction for `HS256` / `HS384` / `HS512`, as the JSDoc always promised, instead of signing an id_token that no relying party can verify without the shared secret. Switch to an RS / PS / ES / EdDSA key before upgrading if you configured an HMAC id_token.
