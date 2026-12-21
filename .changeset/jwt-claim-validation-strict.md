---
'@exortek/jwt': minor
---

Security: `verify` closes five claim-validation gaps that needed a validly signed token. `exp`, `nbf` and `iat` must be finite numbers (`{"exp":1e400}` parsed to `Infinity` and never expired). An `iat` in the future no longer satisfies `maxAge`; it is refused with `INVALID_PAYLOAD` unless it is within `clockTolerance`. A negative `clockTolerance` throws `INVALID_ARGUMENT`. `requiredClaims` ignores inherited names such as `toString`. A non-string `iss` is refused with `INVALID_ISSUER` instead of being coerced by a RegExp matcher, and `g` / `y` RegExp matchers no longer alternate between accept and reject. New opt-in `requireExp: true` refuses tokens with no `exp` claim. **Behaviour change:** tokens that relied on any of the rejected shapes now fail verification.
