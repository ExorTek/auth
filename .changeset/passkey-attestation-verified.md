---
'@exortek/passkey': minor
---

`registration.finish` now returns `attestation.verified`, a boolean that is `true` only when the attestation chain verified to a trust anchor you supplied. Before, callers had to compare `attestation.trustPath` to `'trust-anchor'` themselves.
