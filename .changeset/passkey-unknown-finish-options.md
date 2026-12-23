---
"@exortek/passkey": major
---

**Breaking:** `registration.finish` and `authentication.finish` refuse an option they do not take with `INVALID_ARGUMENT`, naming it, before the challenge is consumed. A misspelt option (`requireUV`, `expectedUserID`) or a shape no API has (`attestation: { androidSafetynet }`) used to be ignored, so the setting it meant never applied and nothing said so. Code that passes the same object to `begin` and `finish` must split it: `rp`, `user` and other `begin` options are refused at `finish`.
