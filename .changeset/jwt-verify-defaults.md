---
"@exortek/jwt": major
---

Require `exp` by default, tighten the time checks, and read options and headers strictly.

- **Breaking:** `verify` requires `exp` by default (`MISSING_CLAIM`); pass `requireExp: false` to accept a token without one.
- **Breaking:** a token is expired from its `exp` second on (`now >= exp + clockTolerance`, RFC 7519 §4.1.4), and an `iat` later than `now + clockTolerance` is refused (`INVALID_PAYLOAD`) whether or not `maxAge` is set.
- **Breaking:** a `currentDate` that is not a valid `Date` throws `INVALID_ARGUMENT`. An Invalid Date switched every time check off; a number or string was ignored.
- **Breaking:** `requiredClaims` / `requiredScopes` must be arrays of strings, `typ` a string or array of strings, `knownCriticalHeaders` an iterable of strings that is not a string, `maxTokenSize` a non-negative integer (`INVALID_ARGUMENT`). `requiredClaims: 'sub'` used to check the claims `s`, `u` and `b`.
- **Breaking:** a protected header whose `kid` is not a string is refused before the resolver runs, and `crit` may not list a spec-defined parameter (`INVALID_HEADER`).
- **Breaking:** `sign` refuses `alg`, `crit` and `b64` in `options.header` (`alg` was dropped silently, `crit` / `b64` emitted a header `verify` then refused), an own `__proto__` member and non-string `typ` / `kid` / `cty` (`INVALID_HEADER`), and a non-object `options.header` (`INVALID_ARGUMENT`). `header: { typ: undefined }` no longer drops `typ`; sign with `@exortek/jws` for an untyped token. New `options.crit` sets `crit`.
- **Breaking:** RSA keys with a modulus above 8192 bits or an exponent above 32 bits, and small-order Ed25519 public JWKs, are refused with `INVALID_KEY`.
- **Behaviour change:** `typ` is compared as a media type (case-insensitive, a leading `application/` ignored), so `typ: 'at+jwt'` accepts `application/at+jwt`.
- **Behaviour change:** `verifyAccess` pins a top-level `options.typ` when `options.access.typ` is unset; it used to drop it.
- **Behaviour change:** `sign` throws `INVALID_KEY` (with `cause`) when node:crypto cannot sign with the key, `INVALID_PAYLOAD` / `INVALID_HEADER` for values JSON cannot serialise; `decode` throws `INVALID_HEADER` for a header that is not an object; `jwtId.size` must be a positive integer (`INVALID_ARGUMENT`). `jwtId.encoding` also accepts `base64` and `crockford`.
- Public JWKs are imported once per set of key members and HMAC `Buffer` secrets once per Buffer.
