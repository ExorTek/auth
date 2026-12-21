---
'@exortek/otp': patch
---

`normalizeBackupCode`, `compareBackupCode` and `verifyBackupCode` read a typed `O` as `0` and `I` / `L` as `1`, as the Crockford alphabet intends. Pass `{ crockford: false }` for a custom alphabet that uses those letters. The README no longer claims the alphabet has no `0` or `1`.
