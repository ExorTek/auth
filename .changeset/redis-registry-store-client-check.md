---
'@exortek/jwt': patch
'@exortek/paseto': patch
---

The Redis store now rejects a client that lacks `get`, `set`, `del`, `exists`, `scan` or `eval` with `STORE_ERROR` when it is created, instead of failing on first use. The `dialect` option now also applies to the refresh-family index, which used the auto-detected dialect before.
