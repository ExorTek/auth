---
'@exortek/session': patch
'@exortek/security': patch
---

Duration options with an unknown unit (for example `'5 parsecs'`) are now rejected by config validation instead of by the later parse step. The error class and code (`INVALID_ARGUMENT`) are unchanged; the message differs. The validation regex is also no longer quadratic on long whitespace input.
