---
"@exortek/challenge": minor
---

`secret` now accepts a list, newest first, so the signing secret can be rotated without invalidating outstanding tokens. `createChallenge` signs with the first entry and `verifyChallenge` accepts a token signed with any entry. A single secret behaves as before.

A badly shaped `prefix` option now throws with `code: 'INVALID_PREFIX'` instead of `INVALID_ARGUMENT`, matching `@exortek/apikey` and `@exortek/magic-link`. If you branch on the code for this case, update it. A token carrying a different prefix still returns `reason: 'malformed'`.
