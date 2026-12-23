---
"@exortek/crypto": major
---

Refuse weak keys and secrets, accept only the canonical spelling of MACs and encodings, and keep every bad-input failure typed.

- **Breaking:** `encryptAsymmetric`, `decryptAsymmetric`, `encryptHybrid` and `decryptHybrid` require an RSA key of at least 2048 bits, the same floor `sign` / `verify` already enforced. A 512- or 1024-bit RSA key, an `rsa-pss` key, or an EC / Ed25519 / X25519 key throws `INVALID_KEY` (before, small RSA keys encrypted and the others leaked raw OpenSSL errors). A plaintext too long for the key throws `INVALID_ARGUMENT` naming the maximum; any other `publicEncrypt` failure is `INVALID_KEY`.
- **Breaking:** the polymorphic `encrypt` / `decrypt` throw `INVALID_ARGUMENT` for `options.aad` with a public or private key. RSA-OAEP has no associated data and the option used to be dropped silently.
- **Breaking:** `signValue` / `unsignValue` require a secret of at least 16 bytes (32 recommended) and throw `INVALID_ARGUMENT` otherwise, so an unset `COOKIE_SECRET` read as `''` no longer signs forgeable values. `allowShortSecret: true` keeps a short, non-empty secret working during a rotation. `hmac` / `verifyHmac` refuse a zero-length key.
- **Breaking:** `verify` and `verifyHmac` accept a string MAC or signature only in the spelling this library emits: lower-case hex, unpadded base64url, base64 padded to a multiple of 4. Upper-case hex, unpadded or over-padded base64 and padded base64url now return `false`. `decryptWithPassphrase` reads a hex token in lower case only.
- **Breaking:** `encode.hex.decode`, `encode.base64.decode` and `encode.base64url.decode` are canonical by default and throw `INVALID_ENCODING` for other spellings. Pass `{ loose: true }` to read third-party input as before.
- **Behaviour change:** `encryptWithPassphrase` refuses an empty passphrase (`INVALID_ARGUMENT`) and checks `hash` against `sha256` / `sha384` / `sha512` before anything else, so `{ kdf: 5 }` or `{ hash: 'constructor' }` give `UNSUPPORTED_ALGORITHM` instead of a raw `TypeError` or a message read from the object prototype.
- **Behaviour change:** `pbkdf2` caps `keyLength` at 255 × the digest length (8160 bytes for `sha256`) with `INVALID_ARGUMENT`; `2 ** 31` used to surface as a raw `RangeError`.
- The `seal` / `unseal` key cache holds 64 entries in least-recently-used order instead of 8 in insertion order, so several secrets × contexts no longer miss on every call, and it is keyed by a SHA-256 of the secret, so a string secret is no longer held as a map key. New export `clearSealKeyCache()` drops every derived key, for secret retirement and tests.
- `aes-256-cbc` derives its encryption and MAC sub-keys once per `KeyObject` instead of on every call.

`@exortek/session` and `@exortek/opaque` depend on `@exortek/crypto` and need this new major; an application that imports an older `@exortek/crypto` major directly ends up with two copies, and `instanceof CryptoError` checks fail across them.
