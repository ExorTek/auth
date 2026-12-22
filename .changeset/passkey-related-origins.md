---
'@exortek/passkey': minor
---

Add `relatedOrigins.wellKnown({ origins })`, which builds the
`/.well-known/webauthn` document for Related Origin Requests, and
`relatedOrigins.assertExpectedOrigins(...)`, a startup check that every accepted
origin is covered by the RP ID.
