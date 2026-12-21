---
'@exortek/jwks': minor
---

Security: a remote JWKS no longer serves an expired key set after a failed refetch unless `staleWhileError` is set. Previously, with the default `staleWhileError: false`, calls inside `cooldownMs` after a failed refetch were verified against the expired cache, so a rotated-out key kept working while the endpoint was unreachable. Those calls now fail with `FETCH_FAILED`. New `maxStale` option bounds how long past `cacheTtl` stale keys may be served with `staleWhileError: true` (default unbounded, the previous behaviour).
