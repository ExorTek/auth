---
"@exortek/jwt": patch
"@exortek/jwk": patch
"@exortek/jwks": patch
---

Declarations: export the type names the documentation uses from each package root, and stop typing `jwtId: false` as valid.

- `@exortek/jwt` exports `SignResultMeta`. `SignOptions.jwtId` is `true | { size, encoding } | () => string`: `false` type-checked but threw `INVALID_PAYLOAD` at runtime; leave the option out for no `jti`.
- `@exortek/jwk` exports `GeneratedSecretKey`, the result of `generate('oct')`.
- `@exortek/jwks` exports `KeySpec`, `LocalKeySet`, `LocalKeySetOptions`, `KeyEntry`, `RotateOptions`, `HandlerOptions`, `RemoteJWKSOptions` and the new `RemoteResolver` from the package root. The remote resolver's header is typed `{ kid?, alg? }`, since a token without `kid` resolves by `alg`.
