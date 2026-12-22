---
'@exortek/passkey': patch
---

A challenge store that is unreachable or full now raises `STORE_ERROR` (HTTP
500) from `registration.finish` / `authentication.finish`. Before, it raised
`CHALLENGE_INVALID` (400), which told the client its request was bad.
