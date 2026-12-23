---
"@exortek/crypto": patch
---

`uuid7()` stays strictly ordered when a process loads both the ESM and the CommonJS build of the package, for example an ESM application with a CommonJS dependency that requires it. Each build kept its own counter, so ids from the two interleaved out of order within a millisecond. The counter now lives in one process-wide slot that both builds share.
