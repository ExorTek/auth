---
'@exortek/jwks': patch
---

`rotate` keeps the `use` of the key it retires instead of always writing `sig`. `createLocalKeySet` and `rotate` accept `ES256K` (secp256k1), which `jws` and `jwt` already sign with.
