---
'@exortek/passkey': patch
---

`registration.finish({ attestationOptions })` can no longer replace the
verifier's inputs (`attStmt`, `authDataBytes`, `clientDataHash`,
`attestedCredentialData`). Format options such as `trustAnchors` still apply.
