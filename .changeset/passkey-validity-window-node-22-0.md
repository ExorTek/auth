---
"@exortek/passkey": patch
---

Certificate validity windows are now enforced on Node 22.0 to 22.9. `verifyChain` compared the time with `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10; on earlier 22.x releases they read `undefined`, the comparison was always false, and expired or not-yet-valid attestation, MDS and trust-anchor certificates were accepted. The window is now parsed from `validFrom` / `validTo` when the getters are missing, and a window that cannot be read is refused with `ATTESTATION_INVALID`.
