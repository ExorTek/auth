---
'@exortek/security': patch
---

The rate-limit Redis store now picks the `EVAL` calling form the same way the other Redis stores do, so a wrapped ioredis
client without `defineCommand` is called correctly. Fractional TTLs are rounded up to whole milliseconds, and a client no
longer needs a `get` method.
