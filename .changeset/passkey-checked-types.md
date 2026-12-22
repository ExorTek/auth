---
"@exortek/passkey": patch
---

Type declarations are now generated from type-checked sources. Values that were typed `any` (credential
`publicKey` / `publicKeyJwk`, `attestation.certChain`, MDS `rootAnchors` and `certChain`) now carry
their Node `crypto` types. No runtime change.
