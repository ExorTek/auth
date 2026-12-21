---
'@exortek/passkey': minor
---

`registration.finish` accepts `metadata` (the `buildAaguidIndex()` result). The authenticator model is looked up by AAGUID: a model with any `REVOKED` / `ATTESTATION_KEY_COMPROMISE` / `USER_VERIFICATION_BYPASS` / `USER_KEY_*_COMPROMISE` report is refused with the new `MDS_STATUS_REJECTED` (override with `rejectStatuses`), and the statement's `attestationRootCertificates` are added to the trust anchors for the attestation format. `requireMetadata: true` refuses an AAGUID the metadata does not list (`MDS_METADATA_MISSING`). Without `metadata` nothing changes.
