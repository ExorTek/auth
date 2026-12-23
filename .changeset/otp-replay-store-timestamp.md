---
"@exortek/otp": major
---

Refuse a replay store that does not keep the `{ count }` contract, validate the `timestamp` override, and name the right option when `enroll` gets a secret encoding it cannot use.

- **Breaking:** `verifyTotp` / `verifyTotpDetailed` with `replay` throw `OtpError` `INVALID_ARGUMENT` when `replay.store.incr` resolves to anything other than `{ count: <positive integer> }`. A store that answered with a bare number, `{ value }`, a `[count, ttl]` pair, or a raw Redis client passed as the store used to leave `count` undefined, and every replay of a code was accepted without an error. A count other than 1 is a replay.
- **Breaking:** `totp`, `verifyTotp`, `verifyTotpDetailed` and `remainingSeconds` throw `INVALID_ARGUMENT` for a `timestamp` that is not a finite number of ms in `[0, 2^53 - 1]`. A numeric string used to be coerced and accepted, `1e300` failed with a raw `RangeError`, and `remainingSeconds` returned `NaN`. `verifyTotp` also refuses a `t0` that pushes the time step past 2^53 - 1.
- `enroll` with `secretOptions.encoding` `'hex'` or `'raw'` throws `INVALID_ARGUMENT` naming `enroll.options.secretOptions.encoding`, instead of failing inside `provisioningUri` with a message about its `secret`. Authenticator apps read base32 only; `'base32'` and `'base32padded'` work as before.
- With `replay`, the secret is decoded once per verify instead of twice. Replay marker keys are unchanged.
