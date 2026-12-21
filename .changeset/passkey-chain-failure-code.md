---
'@exortek/passkey': minor
---

Attestation verifiers (`packed`, `fido-u2f`, `tpm`, `apple`, `android-key`, `android-safetynet`) now report a chain that fails to validate against a supplied trust anchor as `ATTESTATION_INVALID`. They used to report `ATTESTATION_TRUST_ANCHOR_MISSING`, which is now reserved for the case where no anchor was supplied (for example `requireTrustAnchor` with an unanchored attestation). Code that branches on `err.code` for a chain failure must check `ATTESTATION_INVALID`.
