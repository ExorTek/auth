---
'@exortek/security': patch
---

Correct the `leakyBucket` documentation. It never refused bursts: `leakyBucket` and `tokenBucket` have the same admission
behaviour, a burst of up to `capacity` requests and then the steady rate. Behaviour and stored state are unchanged.
