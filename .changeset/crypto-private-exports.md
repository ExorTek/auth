---
'@exortek/crypto': major
'@exortek/auth': major
---

Removed the undocumented `encode.base64.randomBase64`. Use `random.base64` from
`@exortek/crypto/random`, or `bytes(n).toString('base64')`.
