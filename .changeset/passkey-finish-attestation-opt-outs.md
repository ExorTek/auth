---
'@exortek/passkey': patch
---

`registration.finish` now passes its top-level `allowCriticalExtensions` and `allowWeakCertAlgorithms` options to the attestation verifier. They were documented and validated but never reached the certificate chain check, so the only way to relax it was `attestationOptions[fmt]`. A per-format value in `attestationOptions` still takes precedence.
