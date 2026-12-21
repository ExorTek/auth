---
'@exortek/passkey': patch
---

`verifyMdsBlob` now reports a signing chain that fails to validate against `rootAnchors` as `ATTESTATION_INVALID`, matching the attestation verifiers. It used to report `ATTESTATION_TRUST_ANCHOR_MISSING`. Code that branches on `err.code` for an MDS blob chain failure must check `ATTESTATION_INVALID`.
