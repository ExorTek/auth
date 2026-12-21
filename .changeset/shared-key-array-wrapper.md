---
'@exortek/jws': minor
'@exortek/jwt': minor
---

A verify key array may now hold `{ kid, key }` entries, and a lone key without its own `kid` is used even when the token carries one. Before, an array of `KeyObject`s could never match a token with a `kid`, since a `KeyObject` has no metadata to match on.
