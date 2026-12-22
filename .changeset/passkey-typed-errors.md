---
'@exortek/passkey': patch
---

`begin` / `finish` no longer let other error types through. A bad `challengeSecret`, `challengeStore` or `challengePrefix` used to surface as a `ChallengeError`, and an unusable stored `credential.userHandle` as a `CryptoError`; both are now `PasskeyError` `INVALID_ARGUMENT`. A raw `TypeError` or OpenSSL error from an attestation verifier (for example a credential key that is not on its curve) is now `PasskeyError` `ATTESTATION_INVALID`. The original error is kept as `cause`.
