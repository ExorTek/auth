---
'@exortek/jwe': minor
---

Security: `decrypt()` and `decryptJson()` no longer skip expiry checks on malformed input.

- `clockTolerance` accepts the same values as `@exortek/jwt` (seconds, or a duration string such as `'30s'`) and throws `INVALID_ARGUMENT` for anything else. Previously a string made the comparison `NaN`, so expired tokens were accepted.
- An `exp` claim that is present but not a finite number is rejected with the new `INVALID_PAYLOAD` error code instead of being ignored.
