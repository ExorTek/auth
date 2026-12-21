---
'@exortek/otp': minor
---

Add hashed, single-use backup codes: `hashBackupCode`, `hashBackupCodes`, `verifyHashedBackupCode` and `consumeBackupCode`, plus `enroll({ backupCodeSecret })` returning `backupCodeHashes`.

Security: `verifyBackupCode` only compares plaintext, so a list stored hashed (as the README advised) never matched and the easy path was to store 2FA bypass codes in clear. There was also no way to spend a code atomically; a read, verify, write sequence accepted all 20 of 20 concurrent uses of one code. `consumeBackupCode` resolves true for exactly one caller through an atomic `store.remove`. The `short`, `numeric` and `hex` presets are documented as requiring rate limiting. `verifyBackupCode` is unchanged.
