---
"@exortek/jwk": major
---

Bound RSA keys, refuse small-order Ed25519 keys, and publish usable `key_ops`.

- **Breaking:** `validate` refuses an RSA `e` with a leading zero byte (a second encoding, and so a second thumbprint, of the same key; it also hid `e = 1`), an `e` longer than 32 bits and a modulus above `maxModulusBits` (new option, default 8192).
- **Breaking:** `validate` refuses an Ed25519 `x` of small order (the identity point and the points of order 2, 4 and 8), under which one fixed signature verifies every message.
- **Behaviour change:** the public JWK from `generate` and from `toPublic` carries the public counterpart of `key_ops` (`sign` → `verify`, `decrypt` → `encrypt`, `unwrapKey` → `wrapKey`; `deriveKey` / `deriveBits` dropped, the member omitted when empty). It used to copy `["sign"]`, which every consumer that honours `key_ops` refused as a verification key.
- **Behaviour change:** `generate` looks curves up as own keys (`{ curve: 'constructor' }` is `UNSUPPORTED_CURVE`, was a raw `TypeError`) and requires `publicExponent` to be an odd integer from 3 to 2^32 - 1 (`INVALID_ARGUMENT`).
