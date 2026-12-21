---
'@exortek/passkey': minor
---

Security: reject weak RSA credential public keys. The COSE import measured the modulus including zero padding, so a 1024-bit key left-padded to 256 bytes passed as 2048 bits, and it accepted any public exponent. The modulus is now measured after stripping leading zeros (minimum 2048 bits) and the exponent must be odd and at least 65537, which every real authenticator uses. **Behaviour change:** credentials whose RSA key fails these checks are refused with `PUBLIC_KEY_UNSUPPORTED`.
