---
"@exortek/session": major
---

**Breaking:** `createSessionManager` refuses `bindTo` with `bindStrictness: 'soft'` unless `suspiciousActivity` has a handler (`suspiciousActivity: { onDetected }`, or `suspiciousActivity: true` with `events.onSuspicious`), with `INVALID_ARGUMENT`. Soft mode reports a fingerprint mismatch only through `suspiciousActivity`; without it a cookie replayed from another address was accepted and nothing was reported, while `events.onSuspicious` alone was never called.
