---
'@exortek/session': patch
---

Memory store: a full store no longer logs out other users to make room for one busy account. With no anonymous session left to evict, it now drops the least-recently-used session of the user holding the most sessions (ties: whoever reached that count first), and falls back to the global LRU only when no user holds more than one. The `maxSessionsPerUser` cap also drops the user's least-recently-used session rather than the first one issued.

This does not replace rate limiting: an attacker spreading sessions over many accounts can still fill the store, so throttle the login endpoint.
