---
'@exortek/magic-link': minor
---

**Behaviour change.** `createMagicLink` refuses an `expiresIn` above `maxExpiresIn` (default `'24h'`), so a typo like `'365d'` cannot mint a year-long login link. Raise the ceiling explicitly for longer links. The option docs now say a bare number is milliseconds.
