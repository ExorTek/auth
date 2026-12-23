---
"@exortek/otp": patch
---

`consumeBackupCode` accepts the reply of the atomic deletes its docs recommend.

It used to resolve `true` only when `store.remove(key, hash)` resolved exactly `true`. Redis `SREM` resolves `1` and a SQL `DELETE` reports a row count, so a store built as the docs describe deleted the hash and `consumeBackupCode` still answered `false`: the user's valid recovery code was burnt and the login refused.

`store.remove` may now resolve `true` / `false` or the number of deleted entries (`> 0` means the code was spent). Any other reply (`undefined`, `'OK'`, a result object) throws `INVALID_ARGUMENT`, so a store with the wrong contract fails loudly instead of spending codes silently. The backup-code docs show a complete Redis store and a SQL store, and note that `key` must be a string.
