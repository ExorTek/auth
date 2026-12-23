---
"@exortek/jws": major
---

Refuse malformed headers and keys earlier, keep every failure typed, and let `verifyJson` work with the JWKS resolvers.

- **Breaking:** a protected header whose `kid` is not a string is refused with `INVALID_HEADER` before the key resolver runs (it reached the resolver unchanged, so a `{ "$ne": null }` lookup value came from the token). `sign` refuses a non-string `kid` option.
- **Breaking:** `crit` may not list a parameter RFC 7515 §4.1 defines (`alg`, `kid`, `typ`, …), on sign and on verify, and a listed name must be an own member of the header.
- **Breaking:** `options.header` must be an object (`INVALID_ARGUMENT`); an own `__proto__` member and a non-string `typ`, `kid` or `cty` are refused (`INVALID_HEADER`).
- **Breaking:** `maxTokenSize` and `maxSignatures` must be positive integers and `knownCriticalHeaders` an iterable of strings that is not a string (`INVALID_ARGUMENT`). A string limit used to switch the cap off.
- **Breaking:** RSA keys with a modulus above 8192 bits or a public exponent above 32 bits, and small-order Ed25519 public JWKs, are refused with `INVALID_KEY`.
- **Behaviour change:** `decode` throws `INVALID_HEADER` for a header that is not an object; `sign` throws `INVALID_KEY` (with `cause`) when node:crypto cannot sign with the key for the alg, and `INVALID_PAYLOAD` for a payload JSON cannot serialise. These were raw `TypeError` / OpenSSL errors.
- **Behaviour change:** `verifyJson` moves on to the next signature when the resolver throws an error with code `KEY_NOT_FOUND` (what `@exortek/jwks` throws for an unknown `kid`); any other resolver error still aborts.
- **Behaviour change:** the `verifyJson` size guard counts the payload and each signature's `protected` and `signature` members instead of the whole serialised object.
- A public JWK is imported once per set of key members, so a resolver that returns a fresh object per call no longer re-imports it; `alg` / `use` / `key_ops` of a JWK are checked on every call. An HMAC `Buffer` secret is imported once per Buffer and no longer probed for a DER key on every call.
