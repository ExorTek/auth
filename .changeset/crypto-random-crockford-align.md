---
'@exortek/crypto': minor
---

`random.crockford(size)` now aligns with `encode.crockford`: it is `encode.crockford(random.bytes(size))`, so
`encode.crockford.decode(random.crockford(n))` returns exactly `n` bytes. Previously it used a right-aligned BigInt
encoding (ULID style) that did not round-trip when `size * 8` is not a multiple of 5. Output length
(`ceil(size * 8 / 5)`) and alphabet are unchanged; only the bit alignment of the final character differs for such sizes.
`random.ulid()` is unaffected.
