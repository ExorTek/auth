---
'@exortek/oauth2': minor
---

**Behaviour change.** Relying-party callback hardening:

- A provider `error` on the callback is interpreted only after the flow `state` has been validated, and its free-text `error_description` now lives in `details`, not in the error `message`. Before, a forged cross-site link could plant attacker text in the victim's error.
- OIDC `id_token` checks: `azp`, when present, must equal the client id (also for a single audience); an OIDC callback whose session carries no `nonce` is refused with `NONCE_MISMATCH`. New provider options `requireAtHash` (refuse a token without `at_hash` when an access token was issued) and `idTokenMaxAge` (refuse an old `iat`), both off by default.
- `clientAuth: 'basic'` now form-urlencodes the client id and secret before base64 (RFC 6749 §2.3.1), so a secret containing `:`, `+`, `%` or non-ASCII characters authenticates correctly.
