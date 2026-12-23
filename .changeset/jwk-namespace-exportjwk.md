---
"@exortek/jwk": minor
---

Add `exportJWK` to the `jwk` namespace object, next to `exportPEM`. The documentation called `jwk.exportJWK(key, options)`, which threw `TypeError: jwk.exportJWK is not a function` because only the named export existed.
