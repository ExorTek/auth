---
'@exortek/crypto': minor
---

`sign` and `verify` now bind `options.algo` to the key. The key's type, named curve and RSA modulus size must match the algorithm, otherwise `INVALID_KEY` is thrown. Before, `algo` only chose a hash, so `eddsa` with an RSA key silently produced an RSA signature, `es256` accepted a P-384 key, `rs256` with an EC key leaked a raw OpenSSL error, and 512-bit RSA was accepted. RSA keys under 2048 bits are now refused. Code that relied on a mismatched pair (non-interoperable signatures) will start to throw.
