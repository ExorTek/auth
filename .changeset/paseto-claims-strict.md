---
'@exortek/paseto': minor
---

Claim options are now authoritative: `expiresIn`, `notBefore`, `issuer`, `subject`, `audience`, `jti` and `iat` override the same claim on the payload, so caller-controlled input can no longer choose its own `exp` / `iss` / `aud` / `sub`. Behaviour change: code that relied on a payload claim beating the option now gets the option's value. `exp` / `nbf` / `iat` are parsed as strict RFC 3339 (`"Jan 1 2099"`, `"2099"` and zone-less strings are rejected with `INVALID_TOKEN`). New opt-in verify options `requireExp` and `maxAge` (requires `iat`, rejects old and future-dated tokens). BLAKE2b and HChaCha20 scratch state and derived keys are zeroed after use, and known-answer tests cover both primitives.
