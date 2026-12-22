---
'@exortek/security': patch
---

The CSRF middleware accepts a `Uint8Array` secret, as `csrf.generate` already did.
