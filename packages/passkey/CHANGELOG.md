# @exortek/passkey

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/passkey/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 2.0.0 break existing callers: unconfigured attestation formats fail with `UNSUPPORTED_ATTESTATION_FORMAT` (packed self attestation, without `x5c`, is still accepted by default); `userHandle` is returned only when it matches; a `RegExp` `expectedOrigin` must match the whole origin; cross-origin ceremonies need `expectedTopOrigin`; weak RSA keys are refused; chain failures report `ATTESTATION_INVALID`; `conditional` ignores `allowCredentials`; and `authentication.begin({ userId })` now binds the challenge to that user. Upgrade notes: https://auth.memet.dev/passkey/upgrading
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- af36590: **Breaking for callers that pass `userId` to `authentication.begin` and a credential without `userId` to `finish`: such a login is now refused.**

  `authentication.begin({ userId })` binds the challenge to a user, but `finish` only checked that binding when `expectedUserId` was passed again. A step-up flow that started the ceremony for the pending user and looked the credential up by `response.id` completed with any user's passkey, so someone who knew the victim's password could pass the second step with their own passkey. When the challenge names a user and `expectedUserId` is not passed, `finish` now requires `credential.userId` to equal that user: another user's credential raises `CREDENTIAL_MISMATCH`, and a credential without `userId` raises `INVALID_ARGUMENT`. The result carries the new `userId` field. Challenges issued without `userId` behave as before.
- af36590: **Breaking for `registration.finish` calls that pass a `trustAnchors` or `attestationOptions` key naming no attestation format: such a call now throws `INVALID_ARGUMENT`.**

  Format keys in `trustAnchors`, `attestationOptions` and `allowedAttestationFormats` are now matched ignoring case and dashes, so `fido-u2f`, `fidou2f` and `fidoU2f` all name `fido-u2f`. The camelCase keys the documentation showed (`androidKey`, `androidSafetynet`, `fidoU2f`) used to match nothing and were ignored: the format was then refused, or, once listed in `allowedAttestationFormats`, accepted with `trustPath: 'no-anchor'` and the anchors never used. A key that names no known format, the same format named twice, or a `trustAnchors` value that is not an array is now refused instead of ignored.
- af36590: **Breaking for authenticators or MDS blobs that send an x5c entry that is not plain DER: such an entry is now refused.**

  An attestation `x5c` entry, and a JWS `header.x5c` entry (SafetyNet, MDS blob), must now be exactly one DER certificate; PEM text, bytes before the certificate or trailing bytes are refused with `ATTESTATION_INVALID` (`MDS_BLOB_INVALID` for a blob). OpenSSL reads PEM, skips bytes before the PEM header and ignores bytes after a DER certificate, while the extension checks read the first DER element of the same bytes. An entry made of a forged DER certificate followed by the PEM of a real one was therefore the real certificate for the signature and the chain, and the forged one for the apple nonce, the android-key KeyDescription, the packed / tpm AAGUID and the tpm EKU and SAN: with trust anchors configured, attestations without the required extensions were reported as verified. Trust anchors you pass may still be PEM.
- 5c9c185: Security: bound the work a registration response can cause.

  - The CBOR decoder no longer allocates from a declared element count: arrays and maps larger than the remaining input are rejected, items are counted (4096 per decode) and input is capped at 64 KiB. Previously a few bytes could reserve gigabytes.
  - `findExtension` compares raw OID bytes instead of decoding every extension OID, and `decodeOid` rejects OIDs over 64 bytes and sub-identifiers over 5 bytes. Previously one large `x5c` certificate could block the event loop for tens of seconds.
  - `registration.finish` only runs attestation formats you allow: `none`, plus any format configured through `trustAnchors` or `attestationOptions`, or an explicit `allowedAttestationFormats` list. **Behaviour change:** callers that accept an unconfigured format, such as packed with `x5c` and no trust anchor, must now pass `allowedAttestationFormats`. Packed self attestation (no `x5c`) stays accepted by the default gate; an explicit `allowedAttestationFormats` list must name `packed` to accept it.
  - New limits: `maxAttestationObjectBytes` (64 KiB), `maxX5c` (5) and `maxX5cCertBytes` (4 KiB).
- a8073a7: `registration.finish` now returns `credential.publicKeyBytes` (the raw COSE key) and `credential.publicKeyBase64Url` (the same, as a string), and `authentication.finish` accepts `credential.publicKeyBase64Url`, `publicKeyBytes`, or `publicKeyJwk` plus `algorithm`. The README recipe stored `[...publicKeyCose.entries()]` in a JSON column, which turned every `Uint8Array` into `{"0":7,…}` and made every later login fail with `PUBLIC_KEY_UNSUPPORTED`; store `publicKeyBase64Url` instead. A stored `algorithm` that disagrees with the COSE key is `UNSUPPORTED_ALGORITHM`; corrupt stored bytes are `PUBLIC_KEY_UNSUPPORTED`.

  **Behaviour change.** `registration.begin` validates what it used to pass straight to the browser: `timeoutMs` (positive integer), `authenticatorSelection` fields, `excludeCredentials` entries and `supportedAlgorithms`. An algorithm id outside the supported COSE table (or an empty list) now throws `INVALID_ARGUMENT` instead of being offered to the authenticator. Duplicate `hints` and algorithms are dropped. `attestation: 'indirect'` is still refused.
- 31e3dcb: Malformed client input now always raises `PasskeyError`. Invalid UTF-8 in a CBOR text string is `DECODE_ERROR`; a garbage `x5c` certificate in `packed`, `fido-u2f`, `apple`, `tpm` and `android-key` is `ATTESTATION_INVALID` (a bad trust anchor passed to `toCertificate` is `INVALID_ARGUMENT`); `android-safetynet` and MDS reject a `null` or non-object JWS header or payload and invalid UTF-8 up front. Before, these surfaced as a raw `TypeError` or OpenSSL `Error`, which skipped per-code handling and usually became an HTTP 500.

  **Behaviour change.** The CBOR decoder rejects map keys that are not an integer or a text string (arrays, maps, byte strings, booleans, null) with `DECODE_ERROR`; WebAuthn and COSE use only integer and text keys. Duplicate-key detection previously missed compound keys. Text strings also keep a leading U+FEFF now instead of silently dropping it, and a map key containing U+FEFF is rejected, so a BOM-prefixed `fmt` can no longer collide with `fmt`. `clientDataJSON` that starts with a BOM is `CLIENT_DATA_INVALID`.
- 1f6fbbb: Security: stop trusting client-supplied values the assertion does not sign, and tighten origin checks.

  - `authentication.finish` returned `response.userHandle` as part of a verified result, but the signature does not cover it. An app that looked the user up by the returned handle could be made to log in as someone else. `userHandle` is now returned only when it matches the `credential.userHandle` you stored, and `userHandleVerified` says so. `registration.finish` now returns the `userHandle` to store. **Behaviour change:** pass `returnUnverifiedUserHandle: true` to get the raw value back; identify users from your stored credential row either way.
  - A `RegExp` `expectedOrigin` must now match the whole origin. `/https:\/\/example\.com/` used to accept `https://example.com.attacker.net`. **Behaviour change:** patterns that relied on substring matching must say so explicitly (for example with `.*`).
  - Cross-origin ceremonies now check `topOrigin`. **Behaviour change:** with `allowCrossOriginCeremony: true`, a cross-origin response needs `expectedTopOrigin` (string or array) and is refused with `ORIGIN_MISMATCH` otherwise; `allowAnyTopOrigin: true` restores the old behaviour. Both `finish` results now include `clientData: { origin, crossOrigin, topOrigin }`.
- 33065ab: Security: reject weak RSA credential public keys. The COSE import measured the modulus including zero padding, so a 1024-bit key left-padded to 256 bytes passed as 2048 bits, and it accepted any public exponent. The modulus is now measured after stripping leading zeros (minimum 2048 bits) and the exponent must be odd and at least 65537, which every real authenticator uses. **Behaviour change:** credentials whose RSA key fails these checks are refused with `PUBLIC_KEY_UNSUPPORTED`.
- 97d9bd4: **Behaviour change.** `createChallenge` refuses an empty-string `userId`, `method`, `step` or `nextStep` with `INVALID_ARGUMENT`, and `verifyChallenge` refuses an empty `expectedUserId`, `expectedMethod`, `expectedStep` or `expectedNextStep`. Before, `createChallenge({ userId: '' })` silently dropped the field, so a later `expectedUserId: ''` could never match. `@exortek/passkey` rejects an empty `user.id` / `userId` / `expectedUserId` with its own `PasskeyError`.

  The docs now say plainly that the challenge token is signed, not encrypted: its payload (`userId`, `ip`, `ua`, `metadata`) is readable by whoever holds it, so keep it server-side or in an encrypted cookie.
- 3413706: Harden both WebAuthn ceremonies, attestation, X.509 and MDS handling: options are type-checked before the challenge is spent, client-supplied ids and fields are bound and bounded, the attestation path checks what it used to take on trust, and a few defaults now match what `finish` requires.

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
- 47a6e56: **Breaking:** `registration.finish` and `authentication.finish` refuse an option they do not take with `INVALID_ARGUMENT`, naming it, before the challenge is consumed. A misspelt option (`requireUV`, `expectedUserID`) or a shape no API has (`attestation: { androidSafetynet }`) used to be ignored, so the setting it meant never applied and nothing said so. Code that passes the same object to `begin` and `finish` must split it: `rp`, `user` and other `begin` options are refused at `finish`.

### Minor Changes

- 75868a9: `authentication.begin({ conditional: true })` now always sends an empty
  `allowCredentials`, so autofill can offer any discoverable passkey; a list you
  pass with it is ignored. `registration.finish` returns `residentKey`, the
  client-reported `credProps.rk`.
- 75868a9: `authentication.finish({ onCounterRollback: 'report' })` accepts an assertion
  whose signature counter did not increase and returns `cloneWarning: true`
  instead of throwing `COUNTER_ROLLBACK`. The default stays `'throw'`.
- 75868a9: Add `serializeCredential(result)` and `deserializeCredential(row)`: the
  JSON-safe credential record to store after registration and to pass back to
  `authentication.finish`.
- 66d9629: `@exortek/passkey` no longer depends on `@exortek/crypto`: its only use was
  base64url, which is now built in. The same inputs are accepted, including
  canonically `=`-padded values.
- 75868a9: Accept the RFC 9864 fully-specified COSE algorithms ESP256 (`-9`), Ed25519
  (`-19`) and Ed448 (`-53`). Add them to `supportedAlgorithms` to request them;
  the default list is unchanged.
- 75868a9: `@exortek/passkey/mds` now exports `PasskeyError` and `ErrorCode`.
- 75868a9: PRF outputs are secrets meant to stay in the client. When a response carries
  `prf.results`, they are no longer copied into `extensionResults.client.raw`, and
  a `PASSKEY_PRF_RESULTS_ON_SERVER` process warning is emitted once. The parsed
  `prf.results` is unchanged.
- 75868a9: Add `relatedOrigins.wellKnown({ origins })`, which builds the
  `/.well-known/webauthn` document for Related Origin Requests, and
  `relatedOrigins.assertExpectedOrigins(...)`, a startup check that every accepted
  origin is covered by the RP ID.
- 75868a9: `authentication.finish` accepts `resolveCredential(credentialId, userHandle)`
  instead of `credential` for discoverable logins. It applies the same ownership
  checks and, when no `expectedUserId` is given, requires the assertion's
  `userHandle` to match the stored one. The record comes back as
  `result.credential`.
- 75868a9: Add `signal.unknownCredential`, `signal.allAcceptedCredentials` and
  `signal.currentUserDetails`: the WebAuthn L3 Signal API payloads to hand to
  your client.
- 75868a9: `tpm` attestation results now carry `attestation.tpm` (`manufacturer`, `model`,
  `firmwareVersion`), parsed from the AIK certificate's subjectAltName when
  present. Nothing new is required of the certificate.
- 7250662: Two attestation formats enforce more of the WebAuthn rules. `packed` full attestation now requires a non-empty `C`, `O` and `CN` in the leaf subject (§8.2 step 2.3) and refuses an AAGUID extension marked critical (§8.2.1); `attestationOptions: { packed: { requireSubjectFields: false } }` accepts vendors that omit a field. `android-key` now requires `origin = KM_ORIGIN_GENERATED` and `purpose` to include `KM_PURPOSE_SIGN` in the key description (§8.4 step 4), and `attestationOptions: { 'android-key': { requireHardware: true } }` reads the TEE-enforced list only so a software-only key is refused.

  Both are behaviour changes for attestation statements that previously passed without these properties.
- aa41163: `registration.finish` now returns `attestation.verified`, a boolean that is `true` only when the attestation chain verified to a trust anchor you supplied. Before, callers had to compare `attestation.trustPath` to `'trust-anchor'` themselves.
- 9aa4f3b: Attestation verifiers (`packed`, `fido-u2f`, `tpm`, `apple`, `android-key`, `android-safetynet`) now report a chain that fails to validate against a supplied trust anchor as `ATTESTATION_INVALID`. They used to report `ATTESTATION_TRUST_ANCHOR_MISSING`, which is now reserved for the case where no anchor was supplied (for example `requireTrustAnchor` with an unanchored attestation). Code that branches on `err.code` for a chain failure must check `ATTESTATION_INVALID`.
- 7250662: MDS3 blobs can now be checked for freshness and rollback: `verifyMdsBlob(jws, { requireFresh, graceMs, minNo })` throws the new `MDS_BLOB_STALE` once the blob is past its `nextUpdate` day (plus `graceMs`) or its serial `no` is below `minNo`, so a replayed blob from before a `REVOKED` report no longer verifies. All three are opt-in; without them behaviour is unchanged.

  `buildAaguidIndex` now takes `status` from the report with the latest `effectiveDate` instead of the last array element (the spec does not promise an order; reports without dates still fall back to array order), and adds `compromised: boolean`, true when any report is `REVOKED`, `ATTESTATION_KEY_COMPROMISE`, `USER_VERIFICATION_BYPASS`, `USER_KEY_REMOTE_COMPROMISE` or `USER_KEY_PHYSICAL_COMPROMISE` (exported as `COMPROMISED_STATUSES`).
- 7250662: `registration.finish` accepts `metadata` (the `buildAaguidIndex()` result). The authenticator model is looked up by AAGUID: a model with any `REVOKED` / `ATTESTATION_KEY_COMPROMISE` / `USER_VERIFICATION_BYPASS` / `USER_KEY_*_COMPROMISE` report is refused with the new `MDS_STATUS_REJECTED` (override with `rejectStatuses`), and the statement's `attestationRootCertificates` are added to the trust anchors for the attestation format. `requireMetadata: true` refuses an AAGUID the metadata does not list (`MDS_METADATA_MISSING`). Without `metadata` nothing changes.
- 7250662: Attestation certificate chains are checked more strictly (RFC 5280 §6.1.3). By default `registration.finish` now refuses a chain certificate that carries an unrecognised **critical** extension or a duplicated extension, that is signed with SHA-1 / MD5, or that holds an RSA key under 2048 bits, and an anchor matched by issuer lookup must be inside its validity window. Trust anchors themselves are never judged on their algorithm.

  This is a behaviour change for authenticators whose certificates trip one of these checks: pass `allowCriticalExtensions: ['<oid>']` and/or `allowWeakCertAlgorithms: true` to `registration.finish` to accept them. The same two options exist on `x509/chain` `verifyChain`.

### Patch Changes

- a9280c8: Docs: the README quick start imported `memoryIncrStore` from `@exortek/challenge/stores`, which has no such export, so the first line of the sample failed to load. It now uses `memoryStore()` and names the other challenge stores (`redisStore`, `customStore`). The unused `createChallenge` import is gone.
- af36590: An RSA credential key with a public exponent wider than 32 bits or a modulus over 8192 bits is now refused with `PUBLIC_KEY_UNSUPPORTED`. The exponent was folded into a BigInt one byte at a time with only the 64 KiB CBOR limit as a bound, so a registration with a 64 KB exponent was accepted after blocking the event loop for hundreds of milliseconds, and every later login attempt against that credential blocked it again before the signature was checked. A credential row stored with such a key (a `publicKeyBase64Url` longer than about 3 KiB) is now refused at login immediately and can be deleted.
- af36590: Certificate validity windows are now enforced on Node 22.0 to 22.9. `verifyChain` compared the time with `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10; on earlier 22.x releases they read `undefined`, the comparison was always false, and expired or not-yet-valid attestation, MDS and trust-anchor certificates were accepted. The window is now parsed from `validFrom` / `validTo` when the getters are missing, and a window that cannot be read is refused with `ATTESTATION_INVALID`.
- af36590: The JWS `header.x5c` of an `android-safetynet` attestation and of a FIDO MDS blob is now checked before anything is decoded: at most five entries, each a base64 string of at most 8192 characters. An element such as `{"length": 100000000}` used to reach `Buffer.from`, which allocated that many bytes before any signature or chain check, so a 600-byte request could block the process for seconds and allocate gigabytes.
- 2ac97e0: Type `publicKeyJwk` as `webcrypto.JsonWebKey` from `node:crypto`. `@types/node` 26 no longer exports `JsonWebKey` at the top of `node:crypto`, so the stored-credential and verify-authentication types failed to resolve for projects on those typings. The new reference resolves on `@types/node` 22 through 26. Types only, no runtime change.
- d698af3: `registration.finish`: `attestationOptions[fmt].trustAnchors` no longer replaces the anchors from
  `trustAnchors[fmt]` and the FIDO metadata roots. It is used only when neither supplies any.
- d698af3: Type declarations are now generated from type-checked sources. Values that were typed `any` (credential
  `publicKey` / `publicKeyJwk`, `attestation.certChain`, MDS `rootAnchors` and `certChain`) now carry
  their Node `crypto` types. No runtime change.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- 66d9629: `registration.finish({ attestationOptions })` can no longer replace the
  verifier's inputs (`attStmt`, `authDataBytes`, `clientDataHash`,
  `attestedCredentialData`). Format options such as `trustAnchors` still apply.
- 66d9629: `authentication.finish` now rejects a missing `expectedRpId` / `expectedOrigin`
  or a non-string `challengeToken` with `INVALID_ARGUMENT` before it consumes the
  single-use challenge, as `registration.finish` already did.
  `authentication.begin` rejects a `timeoutMs` that is not a positive integer.
- 2667dd8: CBOR byte strings decoded from a `Buffer` are now copies. Before, they were
  views over the input, so mutating it changed the decoded credential data.
- 2667dd8: A challenge store that is unreachable or full now raises `STORE_ERROR` (HTTP
  500) from `registration.finish` / `authentication.finish`. Before, it raised
  `CHALLENGE_INVALID` (400), which told the client its request was bad.
- a693c14: `lookup()` from `@exortek/passkey/aaguid` returns `null` for `Object.prototype` keys such as `constructor` or `__proto__` instead of returning the inherited value. Its return type is now `{ name: string } | null` (was `any`), and `table` is typed as a `Record<string, { name: string }>`.
- 4cebcd9: The CBOR decoder no longer says a 64-bit length "exceeds Number.MAX_SAFE_INTEGER" when it does not. A byte string, text string, array or map whose u64 length overruns the input now fails with "exceeds remaining input"; one that would fit is still rejected, as before, with "uses a 64-bit encoding, which is not supported". The error class and code (`DECODE_ERROR`) are unchanged.
- bd08232: The CBOR decoder accepts a string, array or map length encoded with a 64-bit argument when the input can hold it. RFC 8949 allows such non-minimal encodings, and an authenticator that emits one was refused with `DECODE_ERROR`. A 64-bit length larger than the remaining input is still refused before anything is allocated.
- ff0ae32: TPM attestation compares the RSA exponent exactly: leading zero bytes are ignored, an exponent wider than 32 bits is rejected, and the value is no longer folded through int32 shifts, so a 6-byte `01 00 00 01 00 01` can no longer alias the TPM's 65537. `authentication.finish` with a `publicKey` KeyObject now requires `credential.algorithm` (`INVALID_ARGUMENT` when missing) and checks the algorithm against the key's type and curve (`UNSUPPORTED_ALGORITHM` on a mismatch, `PUBLIC_KEY_UNSUPPORTED` for a non-public key) instead of failing later with a raw OpenSSL error.
- 93e1dc1: `registration.finish` now passes its top-level `allowCriticalExtensions` and `allowWeakCertAlgorithms` options to the attestation verifier. They were documented and validated but never reached the certificate chain check, so the only way to relax it was `attestationOptions[fmt]`. A per-format value in `attestationOptions` still takes precedence.
- 8624f09: `verifyMdsBlob` now accepts ES256-signed MDS blobs. It read the JWS signature as DER, but JWS ES256 signatures are the raw 64-byte R||S pair (RFC 7518 §3.4), so every correctly signed ES256 blob was rejected with `MDS_BLOB_INVALID`. DER-encoded signatures are now refused. RS256 is unaffected.
- f023bda: The signature on an MDS3 blob or an android-safetynet response is now rejected when the leaf certificate key does not fit `header.alg`: `RS256` needs an RSA key, `ES256` needs a P-256 key. Before, an ECDSA signature was accepted under `RS256`, and a key on another 256-bit curve (or a short RSA key) was accepted under `ES256`.
- 4eedbcd: `verifyMdsBlob` now reports a signing chain that fails to validate against `rootAnchors` as `ATTESTATION_INVALID`, matching the attestation verifiers. It used to report `ATTESTATION_TRUST_ANCHOR_MISSING`. Code that branches on `err.code` for an MDS blob chain failure must check `ATTESTATION_INVALID`.
- 0a2f6e7: README: add `DECODE_ERROR` to the error catalogue.
- 51cc799: `begin` / `finish` no longer let other error types through. A bad `challengeSecret`, `challengeStore` or `challengePrefix` used to surface as a `ChallengeError`, and an unusable stored `credential.userHandle` as a `CryptoError`; both are now `PasskeyError` `INVALID_ARGUMENT`. A raw `TypeError` or OpenSSL error from an attestation verifier (for example a credential key that is not on its curve) is now `PasskeyError` `ATTESTATION_INVALID`. The original error is kept as `cause`.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- c7599f3: The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 3cb5602: Requires the new major of `@exortek/challenge`. Passkey challenge tokens are now minted as `chall_v2` (signed with a key derived from the secret instead of the raw secret); `chall_v1` tokens issued before the upgrade still verify. During a rolling deploy, an instance still on the previous passkey release cannot verify a `chall_v2` token minted by an upgraded instance, so a ceremony that starts on a new instance and finishes on an old one fails with `CHALLENGE_INVALID`: upgrade every instance before relying on new challenges, or keep the challenge TTL short across the deploy. A challenge store whose `incr` resolves anything other than `{ count: positive integer }` now fails the ceremony with `STORE_ERROR` instead of `CHALLENGE_ALREADY_USED`. An application that imports `@exortek/challenge` directly at the old major ends up with two copies.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.
- Updated dependencies
  - @exortek/challenge@3.0.0

## 2.0.0

### Major Changes

- d370002: - `authentication.finish` binds the assertion to the stored credential and its owner: `credential.id` is required and must equal the assertion's credential id; with `expectedUserId`, `credential.userId` is required and must match; a stored `credential.userHandle` must equal the response's. Mismatches are the new `CREDENTIAL_MISMATCH`. Previously an attacker's own passkey could complete a victim's ceremony in apps that resolved the credential and the user separately.
  - `requireTrustAnchor` admits only chains verified to an anchor — `none` and `packed` self attestation are no longer exempt.
  - TPM attestation checks the AIK certificate's AAGUID extension; attestation chains honour `pathLenConstraint`; SafetyNet / packed subject checks compare parsed attributes (escaped commas no longer smuggle a CN / OU).
  - MDS index entries carry `statusReports` and the latest `status`.
  - COSE keys must match their algorithm's key type; duplicate byte-string CBOR map keys are rejected; authenticator extension keys can't swap a prototype.
  
  **Migration:** pass `credential.id` (and `credential.userId` when you use `expectedUserId`) to `authentication.finish`. With `requireTrustAnchor`, expect `none` / self attestation to be refused.

### Patch Changes

- Updated dependencies [d370002]
- Updated dependencies [ef623b3]
- Updated dependencies [9953042]
  - @exortek/challenge@2.0.0
  - @exortek/crypto@2.0.0

## 1.1.0

### Minor Changes

- ee78259: Every passkey failure now throws a typed `PasskeyError` with a branchable `code`. The binary parsers (CBOR,
  ASN.1 DER, COSE, X.509, and the WebAuthn authenticator/client-data readers) previously threw generic `Error`s, so a
  malformed attestation or assertion surfaced from the public API with no `code` — breaking the package's "branch on
  `err.code`" contract. They now carry proper codes, including a new `ErrorCode.DECODE_ERROR` for low-level CBOR/DER
  decode failures. Existing `try/catch` keeps working (`PasskeyError extends Error`); the new capability is that
  `err.code` is now populated for parser failures too.

  Internally, the 24 per-code `throwXxx` factory exports were removed in favour of constructing `PasskeyError` directly
  (matching jwt / apikey / session), and the argument checks now use `@exortek/shared/predicates`. No public-API surface
  was removed — `index` only ever re-exported `PasskeyError` and `ErrorCode`.

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

- e9fc662: Publish sanctioned cross-package edges with a `workspace:^` range instead of `workspace:*`. The exact pin
  forced an exact `@exortek/crypto` (and, for passkey, `@exortek/challenge`) version into consumer trees, which could
  duplicate a copy of the dependency; the caret range dedupes to a single shared install. Aligns both manifests with the
  range policy in `AGENTS.md`.
- 3f6ce12: Correct and expand the built-in AAGUID → authenticator-name baseline (`@exortek/passkey/aaguid`), verified
  against the Passkey.dev community list.

  Two entries were wrong:

  - `d548826e-79b4-db40-a3d8-11116f7e8349` is **Bitwarden**, not "Google Password Manager (Android)" — a real Bitwarden
    passkey was reported under the wrong name (and no such Google AAGUID exists).
  - `d197a58d-4c07-4cff-8180-4e6c8fdd9c05` was labelled "Bitwarden" but is not Bitwarden's AAGUID; removed.

  Also renamed `fbfc3007-…` from "iCloud Keychain" to its current name **Apple Passwords**, and added six common
  providers: Bitwarden, Dashlane, Keeper, NordPass, Samsung Pass, Chrome on Mac, Edge on Mac.

- Updated dependencies [89aea87]
  - @exortek/challenge@1.1.3
  - @exortek/crypto@1.1.1

## 1.0.3

### Patch Changes

- b9e0647: Publish only the package-root README, CHANGELOG and LICENSE.

  The `files` list matched those names at any depth rather than just the root, so a nested document was published
  alongside them — `@exortek/oauth2` shipped its `examples/README.md`. The entries are now anchored to the package root.

- Updated dependencies [b827c5c]
- Updated dependencies [b9e0647]
- Updated dependencies [0a94f13]
- Updated dependencies [828f4ae]
  - @exortek/crypto@1.1.0
  - @exortek/challenge@1.1.2

## 1.0.2

### Patch Changes

- Updated dependencies [e53ae64]
  - @exortek/challenge@1.1.1
  - @exortek/crypto@1.0.9

## 1.0.1

### Patch Changes

- c8dcb42: Docs only. Align the README with the shared package template (add the tests / install-size / types badges,
  the Docs link and a Why section) and replace the box-drawing section dividers in the README examples with plain
  comments. No runtime code changed — the published 1.0.0 tarball only needed its README refreshed.

## 1.0.0

### Major Changes

- a6a3fe8: Initial release. WebAuthn Level 3 / FIDO2 CTAP2 server verification for Node.js 22+, zero non-`@exortek/*`
  runtime dependencies, server-only.

  **Two flows, two calls each:**

  - `registration.begin` → `registration.finish`
  - `authentication.begin` → `authentication.finish`

  **All seven WebAuthn L3 attestation formats:**

  - `none` (§8.7)
  - `packed` — self + full x5c, `OU=Authenticator Attestation` check, AAGUID cert-extension match (§8.2)
  - `fido-u2f` — legacy U2F, implicit ES256/P-256 (§8.6)
  - `apple` — anonymous attestation, nonce extension check (§8.8)
  - `android-key` — StrongBox / Keystore, `attestationChallenge` in KeyDescription equals clientDataHash (§8.4)
  - `android-safetynet` — JWS RS256, `attest.android.com` leaf CN, CTS profile match with opt-out knob, timestamp window
    (§8.5)
  - `tpm` — TPM 2.0 TPMT_PUBLIC / TPMS_ATTEST parsing, AIK cert profile (TCG-KP-AIK EKU, CA:FALSE, empty subject, SAN)
    (§8.3)

  **Extension I/O:**

  - Registration: `credProps`, `largeBlob`, `prf`, `hmacCreateSecret`, `minPinLength`, `credentialProtectionPolicy`,
    `appidExclude`.
  - Authentication: `largeBlob` (read/write), `prf` (eval + evalByCredential), `hmacGetSecret`, `appid`.
  - Unknown keys pass through untouched.

  **Modern WebAuthn L3 features:**

  - Hints (`security-key` / `client-device` / `hybrid`).
  - Related origins — `rpId` / `expectedRpId` accept string or array.
  - Conditional UI mediation on `authentication.begin`.
  - Backup-state policy dials: `requireBackedUp`, `requireBackupEligible` (accepted on both registration.finish AND
    authentication.finish).
  - `allowCrossOriginCeremony` (default `false`) — reject `clientDataJSON.crossOrigin=true` unless the caller opts in.
  - `attestationOptions?: Record<string, Record<string, unknown>>` on `registration.finish` — per-format knobs, keyed by
    format name (accepts hyphen-squashed keys too). Today lets the caller reach the `android-safetynet` verifier's
    `enforceCtsCheck`, `timestampWindowMs` and `now` options; new formats add knobs here without a signature change.

  **Subpaths:**

  - `@exortek/passkey/mds` — FIDO MDS3 blob verifier + AAGUID index builder (`verifyMdsBlob`, `buildAaguidIndex`).
  - `@exortek/passkey/aaguid` — offline `AAGUID → { name }` lookup with a ~15-entry curated baseline.

  **Trust:**

  - Full X.509 chain verification with the GHSA-6hxq-p678-4hr2 guard (self-signed cert inside `x5c` cannot bypass
    RP-supplied anchors).
  - Any certificate used as an issuer must be a CA (`basicConstraints cA=TRUE`, RFC 5280 §6.1.4) — stricter than
    `@simplewebauthn/server`.
  - Intermediate certs recognised as trust anchors (matches `@simplewebauthn/server` v13.0 behaviour).
  - Opt-in `requireTrustAnchor` on `registration.finish` — turns an unanchored chain-bearing attestation
    (`trustPath: 'no-anchor'`) into a hard `ATTESTATION_TRUST_ANCHOR_MISSING` (`none` / packed-self exempt).
  - `android-key` rejects a KeyDescription carrying `allApplications [600]` in either AuthorizationList (§8.4 step 4) —
    the key must be RP-scoped.
  - Both finish flows reject `response.id !== response.rawId` (parity with `@simplewebauthn/server`).
  - Default root CAs deliberately NOT bundled — vendor rotation makes pinning risky; callers supply their own
    `trustAnchors`.

  **In-house cryptographic stack:**

  - Minimal CBOR decoder (RFC 8949 subset — no tags, no indefinite length, strict duplicate-key rejection).
  - COSE key parser (RFC 8152 + RFC 8230), both directions.
  - Minimal ASN.1/DER walker for X.509 extension raw-bytes access (AAGUID OID, Apple nonce OID, KeyDescription OID,
    TCG-KP-AIK EKU).
  - Node's built-in `X509Certificate` + `crypto` for signatures.

  **Errors:** `PasskeyError` with 22 `ErrorCode` values — every code has a throwing factory (`throwXxx`) that is
  exercised by tests, including the four flag-policy codes (`USER_PRESENCE_REQUIRED`, `USER_VERIFICATION_REQUIRED`,
  `BACKUP_ELIGIBLE_REQUIRED`, `BACKED_UP_REQUIRED`) — no dead codes.

  **Challenge lifecycle** delegated to `@exortek/challenge` (single-use, TTL, method+step binding, replay guard via
  `IncrStore`).

  **Tests:** 309 total, real ECDSA / RSA / Ed25519 signatures produced via `node:crypto`, X.509 cert chains minted via
  openssl at test time (skipped when openssl absent). Covers packed self + full mode, none, fido-u2f, apple,
  android-key, android-safetynet, tpm; every flag-policy `ErrorCode` fires end-to-end; plus regression tests for the
  CBOR depth cap, DER length/high-tag parsing, the SafetyNet CN subdomain bypass, non-CA issuer rejection,
  `requireTrustAnchor`, and `android-key` `allApplications`.

  **Key hygiene:** RSA credential keys with a modulus below 2048 bits are rejected at import (both COSE key import and
  TPM `pubArea` RSA branch); packed leaf certificates are rewired against `basicConstraints CA:TRUE` per §8.2 step 2.3.

  **Deliberately out of scope for 1.0.0:**

  - Remaining `android-key` `AuthorizationList` fields beyond `allApplications` (`origin` = KM_ORIGIN_GENERATED,
    `purpose` ⊇ KM_PURPOSE_SIGN) — matching `@simplewebauthn/server`, which also checks only `allApplications`.
  - TPM `subjectAltName` deep parse for `tpmManufacturer` / `tpmModel` / `tpmVersion` directory attributes.
  - Bundled default root CAs per format.
  - Online revocation (CRL/OCSP) — kept out of the verify hot path; a cached, opt-in hook is the intended future shape.
