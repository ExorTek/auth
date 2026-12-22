---
"@exortek/passkey": patch
---

Type `publicKeyJwk` as `webcrypto.JsonWebKey` from `node:crypto`. `@types/node` 26 no longer exports `JsonWebKey` at the top of `node:crypto`, so the stored-credential and verify-authentication types failed to resolve for projects on those typings. The new reference resolves on `@types/node` 22 through 26. Types only, no runtime change.
