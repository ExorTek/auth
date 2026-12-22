---
'@exortek/passkey': patch
---

The signature on an MDS3 blob or an android-safetynet response is now rejected when the leaf certificate key does not fit `header.alg`: `RS256` needs an RSA key, `ES256` needs a P-256 key. Before, an ECDSA signature was accepted under `RS256`, and a key on another 256-bit curve (or a short RSA key) was accepted under `ES256`.
