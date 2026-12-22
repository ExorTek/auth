---
'@exortek/passkey': minor
---

`authentication.finish({ onCounterRollback: 'report' })` accepts an assertion
whose signature counter did not increase and returns `cloneWarning: true`
instead of throwing `COUNTER_ROLLBACK`. The default stays `'throw'`.
