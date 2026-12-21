---
'@exortek/magic-link': patch
---

Fix: the Redis per-owner index set (magic-link's per-email `e:` set) now expires with the records it lists. It was created without a TTL, so it grew for as long as the key existed in Redis. The set's lifetime is raised to the longest TTL of the records added to it and never shortened, and entries for expired records are still pruned lazily on read.
