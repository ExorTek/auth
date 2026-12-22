---
'@exortek/magic-link': minor
---

Separate the signing key from the email-hashing key. The secret was used directly for both the token tag and the `eh` email hash; two sub-keys are now derived from it (`HMAC(secret, 'exortek/magic-link/v2/sig')` and `HMAC(secret, 'exortek/magic-link/v2/email')`), and new tokens carry the `mlink_v2` prefix.

Compatibility:

- `mlink_v1` links issued before the upgrade still verify until they expire, including links with a custom `prefix`. No store migration is needed.
- `DEFAULT_PREFIX` is now `'mlink_v2'`. Passing `prefix: 'mlink_v1'` is treated as the default, so new links are `mlink_v2`.
- `hashEmailValue(secret, email)` returns the new keyed hash, so its output differs from earlier releases. Recompute any value you stored from it.
- Older releases cannot verify new links. During a rolling deploy, a link minted by an upgraded instance fails on one that has not been upgraded yet.
