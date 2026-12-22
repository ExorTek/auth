---
'@exortek/apikey': patch
'@exortek/challenge': patch
'@exortek/crypto': patch
'@exortek/jwe': patch
'@exortek/jwk': patch
'@exortek/jwks': patch
'@exortek/jws': patch
'@exortek/jwt': patch
'@exortek/magic-link': patch
'@exortek/oauth2': patch
'@exortek/oidc': patch
'@exortek/opaque': patch
'@exortek/otp': patch
'@exortek/paseto': patch
'@exortek/passkey': patch
'@exortek/password': patch
'@exortek/security': patch
'@exortek/session': patch
'@exortek/ua': patch
---

The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
