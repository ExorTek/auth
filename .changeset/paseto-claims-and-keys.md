---
"@exortek/paseto": major
---

Require `exp` by default, validate dates and options, and accept only Ed25519 keys.

- **Breaking:** a claims token without `exp` is refused by default (`CLAIM_MISMATCH`); pass `requireExp: false` to accept one.
- **Breaking:** a present `iat` later than now + `clockTolerance` is refused (`CLAIM_MISMATCH`), `exp` / `nbf` / `iat` values that are not real dates (February 31st) are refused (`INVALID_TOKEN`), and a negative `clockTolerance` is refused (`INVALID_ARGUMENT`).
- **Breaking:** `requireExp: true` or `maxAge` on a payload that is not a claims object is refused (`CLAIM_MISMATCH`); it used to pass with no expiry at all.
- **Breaking:** `maxTokenSize` must be a non-negative integer, `expiresIn` positive, and `payload.exp` together with `expiresIn` is refused (`INVALID_ARGUMENT`; `expiresIn` used to win silently), also in the token pair.
- **Breaking:** `keys.secret` / `keys.public` refuse a `KeyObject` that is not Ed25519 (a P-256 or X25519 private key became an "Ed25519" key) and small-order Ed25519 public keys (`INVALID_KEY`).
- New `raw: true` option on `decrypt` / `verify` returns the payload (and with `complete` the footer) as a `Buffer`, so binary payloads round-trip.
