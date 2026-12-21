---
'@exortek/password': minor
---

bcrypt gains `mode: 'prehash-v2'`, now the default for `hash`. For passwords over 72 bytes it pre-hashes with a keyed, domain-separated HMAC-SHA-256 instead of plain SHA-256, so `base64(sha256(password))` — obtainable from any unsalted SHA-256 breach corpus — no longer logs in as that user. Existing long-password hashes (`mode: 'prehash'`) keep verifying: with no `mode`, `verify` tries v2 then legacy. The new `bcrypt.verifyDetailed` returns `{ valid, needsRehash }`, where `needsRehash` is `true` when only the legacy form matched, so a login handler can re-hash on the spot. Presets now use `prehash-v2`.
