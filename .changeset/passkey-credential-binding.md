---
'@exortek/passkey': patch
---

TPM attestation compares the RSA exponent exactly: leading zero bytes are ignored, an exponent wider than 32 bits is rejected, and the value is no longer folded through int32 shifts, so a 6-byte `01 00 00 01 00 01` can no longer alias the TPM's 65537. `authentication.finish` with a `publicKey` KeyObject now requires `credential.algorithm` (`INVALID_ARGUMENT` when missing) and checks the algorithm against the key's type and curve (`UNSUPPORTED_ALGORITHM` on a mismatch, `PUBLIC_KEY_UNSUPPORTED` for a non-public key) instead of failing later with a raw OpenSSL error.
