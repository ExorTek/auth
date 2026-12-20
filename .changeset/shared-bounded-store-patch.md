---
'@exortek/magic-link': patch
'@exortek/oauth2': patch
---

The in-memory counter store now throws a typed error (`code: 'STORE_FULL'`) instead of a bare `Error` when every slot holds a live key. Live keys are still never evicted.
