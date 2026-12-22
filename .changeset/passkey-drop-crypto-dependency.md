---
'@exortek/passkey': minor
---

`@exortek/passkey` no longer depends on `@exortek/crypto`: its only use was
base64url, which is now built in. The same inputs are accepted, including
canonically `=`-padded values.
