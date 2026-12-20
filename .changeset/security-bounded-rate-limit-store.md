---
'@exortek/security': minor
---

Security: the memory rate-limit store no longer lets a flood of new keys lift an existing throttle.

Previously, when `maxKeys` was reached the store evicted the least-recently-used key whatever it held, so an attacker creating thousands of junk keys (usernames, or IPv6 /64 buckets from a /48) reset the counter or ended the `withBan` ban that was throttling a victim key. The store now keeps every key that is holding a caller back: an active ban, a counter past its limit, and an exhausted token or leaky bucket. Everything else is still evicted least-recently-used. If only protected keys remain, the new key is refused with a `StoreFullError` (`code: 'STORE_FULL'`) and the Express and Fastify middleware answer `429` for that client.

A counter that is still under its limit can be evicted; for attacker-chosen keys at scale, use the Redis store. Custom stores may receive an optional trailing hint argument on `incr`, `set` and `compareAndSet` and can ignore it.
