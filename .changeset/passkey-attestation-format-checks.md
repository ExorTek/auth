---
'@exortek/passkey': minor
---

Two attestation formats enforce more of the WebAuthn rules. `packed` full attestation now requires a non-empty `C`, `O` and `CN` in the leaf subject (§8.2 step 2.3) and refuses an AAGUID extension marked critical (§8.2.1); `attestationOptions: { packed: { requireSubjectFields: false } }` accepts vendors that omit a field. `android-key` now requires `origin = KM_ORIGIN_GENERATED` and `purpose` to include `KM_PURPOSE_SIGN` in the key description (§8.4 step 4), and `attestationOptions: { 'android-key': { requireHardware: true } }` reads the TEE-enforced list only so a software-only key is refused.

Both are behaviour changes for attestation statements that previously passed without these properties.
