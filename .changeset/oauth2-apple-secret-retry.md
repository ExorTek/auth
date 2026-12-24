---
'@exortek/oauth2': patch
---

Fix the Apple preset caching a failed client-secret signing, which made every later login fail until restart; the next call now retries.
