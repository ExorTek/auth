---
'@exortek/magic-link': patch
---

`memoryStore` now rejects an invalid `maxRateKeys` with `MagicLinkError` `INVALID_ARGUMENT` instead of a `TypeError`.
