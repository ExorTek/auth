---
"@exortek/ua": major
---

Crawler verification, parse cache and middleware hardening.

- **Breaking:** the object `parse()` returns is frozen; a write on it throws in strict mode. It is cached and shared by every caller with the same user agent, so a property one caller wrote showed up in the next caller's result.
- **Breaking:** `uaMiddleware` checks `hints` (each must be an HTTP header name) and `attach` / `property` (no prototype member names) at construction and throws `UaError` `INVALID_ARGUMENT`; a bad hint was a 500 on every request.
- **Behaviour change:** crawler verification looks up PTR records with `resolvePtr()`, so a failing resolver (SERVFAIL, REFUSED, unreachable) is unverified and follows `onError`, no longer spoofed and answered 403. A spoofed verdict is cached for at most five minutes. Verification reuses one resolver, allows at most `maxLookups` (default 50) lookups in flight and caches spoofed or unverified verdicts per IPv6 `/64`.
- **Behaviour change:** IPv4 written inside IPv6 in hex (`::ffff:cb00:7107`) or NAT64 (`64:ff9b::/96`) form is read as the IPv4 address; fingerprints taken with the subnet or IP option for such clients change once.
- **Behaviour change:** Baiduspider, Bytespider, PetalBot, Yahoo! Slurp, msnbot and GoogleOther are detected, and Brave and four device rules match, where the rule engine's keyword skipped them.
- The parse cache is keyed by client-hint name as well as value, so one crafted request can no longer poison the result for every later client with the same user agent.
- `createFingerprint` takes the first value of an array header, and ignores a non-string IP, instead of throwing a `TypeError`.
- The middleware's per-request copy of the parse result is built from cached descriptors.
