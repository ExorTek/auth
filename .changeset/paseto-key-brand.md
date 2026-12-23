---
"@exortek/paseto": patch
---

Accept a `PasetoKey` created by another copy of the package. The API checked keys by class identity, so a key made by the CommonJS build was refused by the ESM build (and the other way round) with `INVALID_KEY_PURPOSE`, although it was a valid key: a TypeScript project compiled to CommonJS that passed its keys to `@exortek/oauth2`'s `pasetoIssuer` (loaded as ESM) failed at start-up with "requires a v4 secret and a v4 public PasetoKey". Keys now carry a brand shared by every copy (`Symbol.for('@exortek/paseto.PasetoKey')`); `instanceof PasetoKey` recognises it, and a key of another copy is re-read from its wire bytes through this copy's validators before use, keeping its purpose. A plain object without the brand is still refused.

The token-pair check that a non-opaque refresh key differs from the access key now also compares keys from different copies; two copies of the same key were taken as different keys.
