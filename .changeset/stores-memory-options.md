---
'@exortek/opaque': minor
'@exortek/magic-link': patch
---

The memory stores reject invalid `sweepMs` (and, for magic-link, `maxRecords`) values with the package error instead of
accepting them: `sweepMs: 0` used to start a 1 ms timer and `maxRecords: 0` refused every link.

`@exortek/opaque`: the memory store now also exposes `_stop()`, the name the other packages use. `stop()` keeps working.
