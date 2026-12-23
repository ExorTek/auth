---
"@exortek/passkey": major
---

Released as a major version. Changes filed as minor since 2.0.0 break existing callers: unconfigured attestation formats (packed self attestation included) fail with `UNSUPPORTED_ATTESTATION_FORMAT`; `userHandle` is returned only when it matches; a `RegExp` `expectedOrigin` must match the whole origin; cross-origin ceremonies need `expectedTopOrigin`; weak RSA keys are refused; chain failures report `ATTESTATION_INVALID`; `conditional` ignores `allowCredentials`; and `authentication.begin({ userId })` now binds the challenge to that user. Upgrade notes: https://auth.memet.dev/passkey/upgrading
