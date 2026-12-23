---
"@exortek/passkey": minor
---

**Breaking for authenticators or MDS blobs that send an x5c entry that is not plain DER: such an entry is now refused.**

An attestation `x5c` entry, and a JWS `header.x5c` entry (SafetyNet, MDS blob), must now be exactly one DER certificate; PEM text, bytes before the certificate or trailing bytes are refused with `ATTESTATION_INVALID` (`MDS_BLOB_INVALID` for a blob). OpenSSL reads PEM, skips bytes before the PEM header and ignores bytes after a DER certificate, while the extension checks read the first DER element of the same bytes. An entry made of a forged DER certificate followed by the PEM of a real one was therefore the real certificate for the signature and the chain, and the forged one for the apple nonce, the android-key KeyDescription, the packed / tpm AAGUID and the tpm EKU and SAN: with trust anchors configured, attestations without the required extensions were reported as verified. Trust anchors you pass may still be PEM.
