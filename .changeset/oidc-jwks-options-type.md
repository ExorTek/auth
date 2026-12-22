---
"@exortek/oidc": patch
---

Fix the published type of `createClient`'s `jwksOptions`: it pointed at a type that `@exortek/jwks` does not export from its root, so it did not resolve. It now refers to `RemoteJWKSOptions` from `@exortek/jwks/remote`. No runtime change.
