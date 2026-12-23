---
"@exortek/jwe": major
---

Authenticate the JSON `aad` member exactly, enforce `nbf`, and read headers and options strictly.

- **Breaking:** `decryptJson` refuses an `aad` member that is not a canonical base64url string (`INVALID_TOKEN`). Non-ASCII characters were folded to one byte before authentication, so a modified `aad` still decrypted while the application decoded a different value. The authenticated AAD is returned as `result.aad`; use it, never `jwe.aad`.
- **Breaking:** a payload is expired from its `exp` second on, and a future `nbf` is refused with the new code `TOKEN_NOT_YET_VALID` (a non-numeric `nbf` is `INVALID_PAYLOAD`).
- **Breaking:** a non-string `kid` in any header is `INVALID_HEADER` before the resolver runs; `encrypt` / `encryptJson` refuse a non-string `kid` option.
- **Breaking:** `options.header` refuses `alg`, `enc`, `zip`, `epk`, `apu`, `apv`, an own `__proto__` and non-string `typ` / `kid` / `cty` (`INVALID_HEADER`), and a non-object bag (`INVALID_ARGUMENT`); a recipient `header` also refuses `crit`. These members were emitted without being applied.
- **Breaking:** `maxTokenSize` and `maxRecipients` must be non-negative integers and `knownCriticalHeaders` an iterable of strings that is not a string (`INVALID_ARGUMENT`). The default `maxRecipients` drops from 8 to 4.
- **Breaking:** ECDH-ES decryption with a key outside P-256 / P-384 / P-521 / X25519 / X448 (secp256k1) is `INVALID_KEY`; `encrypt` now also produces X448 tokens.
- **Behaviour change:** `decryptJson` moves on to the next recipient when the resolver throws an error with code `KEY_NOT_FOUND`, and skips a recipient whose `kid` differs from a single supplied JWK's `kid`. When nothing matches it throws `JweError` `KEY_NOT_FOUND` with the resolver's error as `cause`.
- JWK and PEM keys are imported once and cached; the JSON size guard no longer re-serialises the input.
