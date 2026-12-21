---
'@exortek/passkey': minor
---

Malformed client input now always raises `PasskeyError`. Invalid UTF-8 in a CBOR text string is `DECODE_ERROR`; a garbage `x5c` certificate in `packed`, `fido-u2f`, `apple`, `tpm` and `android-key` is `ATTESTATION_INVALID` (a bad trust anchor passed to `toCertificate` is `INVALID_ARGUMENT`); `android-safetynet` and MDS reject a `null` or non-object JWS header or payload and invalid UTF-8 up front. Before, these surfaced as a raw `TypeError` or OpenSSL `Error`, which skipped per-code handling and usually became an HTTP 500.

**Behaviour change.** The CBOR decoder rejects map keys that are not an integer or a text string (arrays, maps, byte strings, booleans, null) with `DECODE_ERROR`; WebAuthn and COSE use only integer and text keys. Duplicate-key detection previously missed compound keys. Text strings also keep a leading U+FEFF now instead of silently dropping it, and a map key containing U+FEFF is rejected, so a BOM-prefixed `fmt` can no longer collide with `fmt`. `clientDataJSON` that starts with a BOM is `CLIENT_DATA_INVALID`.
