---
'@exortek/passkey': minor
---

Security: bound the work a registration response can cause.

- The CBOR decoder no longer allocates from a declared element count: arrays and maps larger than the remaining input are rejected, items are counted (4096 per decode) and input is capped at 64 KiB. Previously a few bytes could reserve gigabytes.
- `findExtension` compares raw OID bytes instead of decoding every extension OID, and `decodeOid` rejects OIDs over 64 bytes and sub-identifiers over 5 bytes. Previously one large `x5c` certificate could block the event loop for tens of seconds.
- `registration.finish` only runs attestation formats you allow: `none`, plus any format configured through `trustAnchors` or `attestationOptions`, or an explicit `allowedAttestationFormats` list. **Behaviour change:** callers that accept packed self attestation or another unconfigured format must now pass `allowedAttestationFormats`.
- New limits: `maxAttestationObjectBytes` (64 KiB), `maxX5c` (5) and `maxX5cCertBytes` (4 KiB).
