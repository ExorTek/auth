---
"@exortek/passkey": patch
---

`registration.finish`: `attestationOptions[fmt].trustAnchors` no longer replaces the anchors from
`trustAnchors[fmt]` and the FIDO metadata roots. It is used only when neither supplies any.
