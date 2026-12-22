---
"@exortek/session": patch
---

Type declarations are more precise. `customStore()` now returns `SessionStore`, so its result can be passed to `createSessionManager({ store })` from TypeScript without a cast. `rotate()` declares its `claims` / `now` options and returns `previousId` as a `string`. No runtime change.
