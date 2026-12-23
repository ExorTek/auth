---
"@exortek/jwks": patch
---

Docs: every resolver sample passes the `alg` allowlist. The README quick start and the integration sample called `verify(token, resolver)` without options, which `@exortek/jwt` refuses with `MISSING_ALG_ALLOWLIST`; they now call `verify(token, resolver, { alg: ['ES256'] })`, and the integration sample signs with an `expiresIn`. The JSDoc of `createRemoteJWKS` and `resolve` describes the same three-argument call.
