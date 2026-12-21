---
'@exortek/jws': minor
'@exortek/jwt': minor
---

Security: close the Buffer form of HS*/RS* algorithm confusion. The guard that refused a PEM *string* as an HMAC secret did not cover the same key as a `Buffer` (`fs.readFileSync('pub.pem')`) or as SPKI / PKCS#1 / PKCS#8 / SEC1 DER bytes, so with an HS* algorithm in the allowlist an attacker who knows the public key could forge tokens. Buffers and `Uint8Array`s that are PEM or parse as a DER key are now refused with `INVALID_KEY` for HS256/384/512. **Behaviour change:** a shared secret that happens to be a valid DER key is refused; use random bytes.
