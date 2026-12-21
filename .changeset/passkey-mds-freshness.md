---
'@exortek/passkey': minor
---

MDS3 blobs can now be checked for freshness and rollback: `verifyMdsBlob(jws, { requireFresh, graceMs, minNo })` throws the new `MDS_BLOB_STALE` once the blob is past its `nextUpdate` day (plus `graceMs`) or its serial `no` is below `minNo`, so a replayed blob from before a `REVOKED` report no longer verifies. All three are opt-in; without them behaviour is unchanged.

`buildAaguidIndex` now takes `status` from the report with the latest `effectiveDate` instead of the last array element (the spec does not promise an order; reports without dates still fall back to array order), and adds `compromised: boolean`, true when any report is `REVOKED`, `ATTESTATION_KEY_COMPROMISE`, `USER_VERIFICATION_BYPASS`, `USER_KEY_REMOTE_COMPROMISE` or `USER_KEY_PHYSICAL_COMPROMISE` (exported as `COMPROMISED_STATUSES`).
