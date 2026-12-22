---
'@exortek/passkey': minor
---

`authentication.finish` accepts `resolveCredential(credentialId, userHandle)`
instead of `credential` for discoverable logins. It applies the same ownership
checks and, when no `expectedUserId` is given, requires the assertion's
`userHandle` to match the stored one. The record comes back as
`result.credential`.
