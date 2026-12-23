---
"@exortek/passkey": patch
---

Docs: the README quick start imported `memoryIncrStore` from `@exortek/challenge/stores`, which has no such export, so the first line of the sample failed to load. It now uses `memoryStore()` and names the other challenge stores (`redisStore`, `customStore`). The unused `createChallenge` import is gone.
