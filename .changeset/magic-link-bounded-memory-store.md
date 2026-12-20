---
'@exortek/magic-link': minor
---

Security: the memory store no longer loses pending links or locks issuance under a flood.

- A pending link is never evicted. Previously, once `maxRecords` was reached the oldest record was dropped, so a flood of requests turned a victim's link into `not_found`. The store now reclaims consumed and expired records, and otherwise refuses the new record.
- Rate counters past their `maxPerEmail` cap are protected and counters under it can be evicted, so 10 000 distinct emails no longer lock every `createMagicLink` call. `memoryStore({ maxRateKeys })` sizes the counter table.
- A full store surfaces as the new `MagicLinkError` code `STORE_FULL` (status 503), separate from `STORE_ERROR`. **Behaviour change:** code that handled a full store as a generic error should handle `STORE_FULL`.
- New opt-in `maxPendingPerEmail` on `createMagicLink` revokes the oldest pending links beyond the cap. Nothing is revoked unless you set it.
