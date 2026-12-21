---
'@exortek/crypto': minor
---

`seal` and `unseal` take `options.context` (1-128 bytes). It is mixed into the key derivation, so a token sealed for one flow fails with `TOKEN_TAMPERED` in any other flow that shares the secret, without every handler having to check a `purpose` field. Tokens sealed without a context are unchanged and only open without one. The GCM tag length is now pinned on decrypt.
