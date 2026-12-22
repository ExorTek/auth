---
'@exortek/crypto': major
'@exortek/auth': major
---

`seal()` no longer takes a bare number as `ttl`. It meant seconds here and
milliseconds in every other duration option, so `{ ttl: 60000 }` silently made
a 16-hour token.

Migration:

- `seal(x, secret, { ttl: 900 })` → `seal(x, secret, { ttlSeconds: 900 })`
  (or `{ ttl: '15m' }`)
- `ttlMs` is available for millisecond values.
- Pass exactly one of `ttl`, `ttlSeconds`, `ttlMs`.
- `ttl` strings now accept the same units as the rest of the stack
  (`'15 minutes'`, `'2 hours'`, `'1y'`). A unit is required, and fractional or
  negative values are refused.

Tokens already issued still open: the token format did not change.
