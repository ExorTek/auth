---
"@exortek/passkey": patch
---

The JWS `header.x5c` of an `android-safetynet` attestation and of a FIDO MDS blob is now checked before anything is decoded: at most five entries, each a base64 string of at most 8192 characters. An element such as `{"length": 100000000}` used to reach `Buffer.from`, which allocated that many bytes before any signature or chain check, so a 600-byte request could block the process for seconds and allocate gigabytes.
