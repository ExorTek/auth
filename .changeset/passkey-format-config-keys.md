---
"@exortek/passkey": minor
---

**Breaking for `registration.finish` calls that pass a `trustAnchors` or `attestationOptions` key naming no attestation format: such a call now throws `INVALID_ARGUMENT`.**

Format keys in `trustAnchors`, `attestationOptions` and `allowedAttestationFormats` are now matched ignoring case and dashes, so `fido-u2f`, `fidou2f` and `fidoU2f` all name `fido-u2f`. The camelCase keys the documentation showed (`androidKey`, `androidSafetynet`, `fidoU2f`) used to match nothing and were ignored: the format was then refused, or, once listed in `allowedAttestationFormats`, accepted with `trustPath: 'no-anchor'` and the anchors never used. A key that names no known format, the same format named twice, or a `trustAnchors` value that is not an array is now refused instead of ignored.
