---
'@exortek/security': major
---

Argument and config errors are now all `SecurityError` with `INVALID_ARGUMENT`. `cspNonce()` with a bad size threw a `TypeError` before, as did the memory rate-limit store options. Code that catches `TypeError` for these must switch to `SecurityError`.

`rateLimit.stores.custom` now forwards the `{ limit }` hint of `incr` and the `{ protect }` hint of `compareAndSet` to your implementation, as it already did for `set` and `decr`.
