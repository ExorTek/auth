---
"@exortek/security": minor
---

Add `createSafeRedirect(options)`. It validates and copies the redirect options once and returns `(target, overrides?) => result`, with the same checks and results as `safeRedirect`. An override replaces that option for one call; an `undefined` or `null` override keeps the configured value. `safeRedirect` behaves as before.
