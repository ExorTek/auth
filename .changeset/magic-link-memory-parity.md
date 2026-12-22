---
'@exortek/magic-link': patch
---

The memory store now behaves like the Redis store in three edge cases: a record put without `expiresAt` lives 60 s
instead of forever, `put` rejects a record without a string `id`, and `revokeByEmail` no longer counts records that
already expired.
