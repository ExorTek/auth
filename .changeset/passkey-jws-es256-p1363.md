---
'@exortek/passkey': patch
---

`verifyMdsBlob` now accepts ES256-signed MDS blobs. It read the JWS signature as DER, but JWS ES256 signatures are the raw 64-byte R||S pair (RFC 7518 §3.4), so every correctly signed ES256 blob was rejected with `MDS_BLOB_INVALID`. DER-encoded signatures are now refused. RS256 is unaffected.
