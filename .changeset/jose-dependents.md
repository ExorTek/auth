---
"@exortek/oauth2": patch
"@exortek/oidc": patch
"@exortek/password": patch
---

Follow the hardened JOSE packages.

oauth2 and oidc now require `@exortek/jwt`, `@exortek/jws`, `@exortek/jwe`, `@exortek/jwk`, `@exortek/jwks` and `@exortek/paseto` at their new majors; an application that imports an older major of one of them directly ends up with two copies, and `instanceof` checks fail across them. Behaviour is kept where these packages had their own rule: client assertions and request objects still answer "must set exp" for a missing `exp`, and a logout `id_token_hint` without `exp` is still accepted.

oauth2 and password: a failed network request (JWKS, discovery, the HIBP range API) no longer appends the underlying error text to the message, since Node includes the full request URL there; the original error is available as `cause`. oauth2's `allowJwksHost` gate is now awaited before every JWKS fetch, so an async gate works and only `true` passes.
