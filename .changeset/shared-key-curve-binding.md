---
'@exortek/jws': patch
'@exortek/jwt': patch
---

ES256 no longer accepts a P-384 or secp256k1 `KeyObject` / PEM key (and ES384, ES512, ES256K likewise): the curve is checked the way the JWK path already did, so a key on the wrong curve can no longer sign a token no verifier accepts, or let ES256 and ES256K cross over. An `EdDSA` token whose `kid` selects an X25519 JWK now fails with `INVALID_KEY` / `INVALID_SIGNATURE` instead of a raw OpenSSL error that mapped to a 500. A JWK mutated in place (a hot-reloaded secret) is re-imported instead of trusted stale.
