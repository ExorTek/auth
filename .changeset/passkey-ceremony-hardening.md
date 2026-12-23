---
"@exortek/passkey": major
---

Harden both WebAuthn ceremonies, attestation, X.509 and MDS handling: options are type-checked before the challenge is spent, client-supplied ids and fields are bound and bounded, the attestation path checks what it used to take on trust, and a few defaults now match what `finish` requires.

**Breaking changes**

- **Breaking:** `registration.finish` and `authentication.finish` check every option before anything is decoded or the challenge is consumed. A `require*` / `allow*` flag, `conditional`, `requireTrustAnchor`, `allowWeakCertAlgorithms` or `returnUnverifiedUserHandle` that is not a boolean, an `expectedRpId` / `expectedTopOrigin` that is not a non-empty string or array of them, an `expectedOrigin` that is not that or a RegExp, a `supportedAlgorithms` that is not a non-empty array of supported ids, an `allowedAttestationFormats` / `allowCriticalExtensions` that is not an array of strings, a size limit that is not a positive integer, and a `credential.counter` outside `0 … 2^32 - 1` are `INVALID_ARGUMENT`. A value such as `requireUserVerification: null` or `allowCrossOriginCeremony: "false"` used to switch the check off or on silently.
- **Breaking:** `response.id` and `response.rawId` must be base64url of at most 1,023 bytes. `registration.finish` requires an id and refuses one that is not the attested credential id (`CREDENTIAL_MISMATCH`). `authentication.finish` returns the stored `credential.id` as `credentialId`, not the client's value.
- **Breaking:** response fields are bounded before they are decoded: `clientDataJSON` 4,096 bytes, `authenticatorData` 66,000, `signature` 2,048, `userHandle` 64 (`INVALID_ARGUMENT`). With `resolveCredential`, the challenge token's MAC, expiry and binding are checked before the resolver runs, so a forged or expired token never reaches it.
- **Breaking:** the assertion's `userHandle` is compared with the stored one only after the signature verified. A wrong handle with an invalid signature now fails with `SIGNATURE_INVALID` instead of `CREDENTIAL_MISMATCH`, which used to tell a caller without the private key whether a guessed user id owns a credential.
- **Breaking:** `authentication.finish` refuses an assertion whose backup-eligibility flag differs from a stored `credential.backupEligible` (`AUTH_DATA_INVALID`). Rows without the field are not compared.
- **Breaking:** only known `AuthenticatorTransport` strings are kept in `credential.transports`, de-duplicated.
- **Breaking:** `authentication.begin` validates `allowCredentials` like `registration.begin` validates `excludeCredentials`, and requires `rpId` to be a non-empty string or a non-empty array of them. `deserializeCredential` refuses a counter above `2^32 - 1`, an unsupported algorithm, and a non-string `userHandle` / `userId` / `transports` or non-boolean backup flags. `relatedOrigins.assertExpectedOrigins` refuses a single-label `rpId` (other than `localhost`) and names a RegExp `expectedOrigin` as unsupported.
- **Breaking:** an attestation certificate key must fit `attStmt.alg` (packed, android-key, tpm), otherwise `ATTESTATION_INVALID`. RS256/384/512 take an `rsa` key only, PS256/384/512 an `rsa` or `rsa-pss` key. The same rule now applies to a stored `publicKey` KeyObject at login: an `rsa-pss` key with an RS algorithm is `UNSUPPORTED_ALGORITHM`.
- **Breaking:** the weak-certificate gate also refuses RSASSA-PSS signatures with SHA-1 (or no hash parameters), MD4 / MD2 signatures, RSA-PSS keys under 2048 bits, EC keys off P-256 / P-384 / P-521, and DSA keys. `allowWeakCertAlgorithms: true` still waives it.
- **Breaking:** with `metadata`, `requireMetadata: true` requires the attestation to chain to a trust anchor (`ATTESTATION_TRUST_ANCHOR_MISSING`), so `fmt: "none"` with a copied AAGUID no longer passes. When the metadata entry lists `attestationRootCertificates`, the chain is checked against those only, no longer merged with the caller's anchors. Without an explicit `allowedAttestationFormats`, `metadata` allows every attestation format, so the documented metadata-only setup verifies attested registrations. `buildAaguidIndex` keys are lower case.
- **Breaking:** `verifyMdsBlob` requires the blob signer's subject CN or a SAN dNSName to equal `signerName`, default `'mds.fidoalliance.org'` (`MDS_BLOB_INVALID`). Pass a string for a private MDS or `signerName: false` to skip. A blob is verified before its payload is decoded, and a non-string `header.alg` is `MDS_BLOB_INVALID` instead of a `TypeError`.
- **Breaking:** `registration.begin` defaults `authenticatorSelection.userVerification` to `'required'` and `authentication.begin` defaults `userVerification` to `'required'` (was `'preferred'`), matching `finish`'s default `requireUserVerification: true`.
- **Breaking:** `residentKey` is `undefined` when the client's `credProps` output omits `rk` (unknown), instead of `false`.
- **Behaviour change:** the default attestation format gate also accepts `packed` without `x5c` (self attestation), which a conforming client may send under `attestation: 'none'`. `requireTrustAnchor` still refuses it; packed with `x5c` still needs configuration.
- **Behaviour change:** a malformed `response.type` (for example an object) is `INVALID_ARGUMENT` instead of a raw `TypeError`.
- **Behaviour change:** two trust anchors with the same subject are both tried; the result no longer depends on their order.
- **Behaviour change:** parsed trust anchors are cached per anchor array. Do not mutate an anchor array in place; pass a new array instead.

**Features**

- Conditional create: `registration.begin({ conditional: true })` returns `mediation: 'conditional'` and `registration.finish({ conditional: true })` accepts UP = 0, defaulting `requireUserVerification` to `false`. The ceremony type is bound in the challenge, so a client cannot opt out of user presence on a regular registration.
- `authentication.begin({ conditional: true })` returns `mediation: 'conditional'` beside `options`, where `navigator.credentials.get({ publicKey, mediation })` reads it. `options.mediation` is still set and will be removed in a later major.
- Both results carry `userPresent`, `userVerified` and `authenticatorAttachment` (`'platform'` / `'cross-platform'`); the registration result carries `attestation.metadata: { name, status }` for a listed model, and `verifyTpm` reports `aaguidExtensionOk`.

**Performance**

- A stored `publicKeyBase64Url` is imported once and reused across logins (1,000-entry cache).
- Trust anchors and metadata roots are parsed once instead of on every registration.
