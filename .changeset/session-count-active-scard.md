---
'@exortek/session': patch
---

With `concurrentLimit`, the Redis store checks a user's session count with one `SCARD` while they are under the limit,
instead of reading every session record. `SessionStore.countActive` receives an optional `{ limit }` hint, which custom
stores may ignore.
