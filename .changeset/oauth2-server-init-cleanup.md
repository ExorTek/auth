---
"@exortek/oauth2": patch
---

`createServer` no longer leaves sweep timers running when it throws. The default in-memory stores are built before the rest of the configuration is checked; their timers are now stopped if a later check fails, and the original error is rethrown unchanged.
