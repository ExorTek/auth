# @exortek/passkey

> WebAuthn Level 3 / FIDO2 CTAP2 server verification for Node.js 22+ — registration + authentication with an in-house CBOR + COSE + ASN.1 stack, all seven attestation formats, WebAuthn hints, related origins, extension I/O (credProps / largeBlob / prf / hmac-secret / minPinLength / credProtect / appid), FIDO MDS3 verifier + offline AAGUID lookup. Zero non-`@exortek/*` runtime dependencies.

[![npm](https://img.shields.io/npm/v/@exortek/passkey.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/passkey)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/passkey.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/passkey)](https://packagephobia.com/result?p=@exortek/passkey)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![license](https://img.shields.io/npm/l/@exortek/passkey.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

📖 **Docs:** [**auth.memet.dev/passkey**](https://auth.memet.dev/passkey)

Server-only. For the browser side use `@simplewebauthn/browser`, or the browser's own `PublicKeyCredential.parseCreationOptionsFromJSON` / `parseRequestOptionsFromJSON` to turn the JSON options into what `navigator.credentials.create` / `get` take.

## Why

The server half of WebAuthn is deceptively hard: you hand-parse CBOR attestation objects, COSE public keys, and ASN.1 certificate chains, then verify seven attestation formats — each with its own quirks — while enforcing challenge single-use, origin, RP ID hash, the user-presence/verification/backup flag policy, counter monotonicity, and a trust-anchor story that a self-signed cert must not bypass (the exact CVE that hit a major library in 2026). `@exortek/passkey` ships all of it behind two calls per flow — `begin` then `finish` — on an in-house CBOR + COSE + ASN.1/DER + X.509 stack with no runtime dependency outside `@exortek/*`.

## Install

```bash
npm i @exortek/passkey
# or
yarn add @exortek/passkey
```

Node.js 22.10 or newer.

## Quick start

```js
import { registration, authentication } from '@exortek/passkey';
import { memoryStore } from '@exortek/challenge/stores';

// Any @exortek/challenge store works: memoryStore() for one process,
// redisStore(client) behind a load balancer, customStore(...) for your own.
const challengeStore = memoryStore();
const CHALLENGE_SECRET = process.env.PASSKEY_CHALLENGE_SECRET;
const RP = { id: 'example.com', name: 'Example' };
const ORIGIN = 'https://example.com';

// REGISTRATION

// 1. Server mints options + a signed challenge token
app.post('/passkey/register/begin', async (req, res) => {
  const { options, challengeToken } = await registration.begin({
    rp: RP,
    user: { id: req.user.id, name: req.user.email, displayName: req.user.name },
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    hints: ['client-device'],
  });
  // Keep challengeToken server-side (session) or in an encrypted cookie. It is
  // signed, not encrypted: whoever holds it can read the user id inside.
  req.session.passkey = { challengeToken };
  res.json(options);
});

// 2. Browser calls navigator.credentials.create(...), posts the response back
app.post('/passkey/register/finish', async (req, res) => {
  const { credential, userHandle, aaguid, deviceType, backedUp, attestation } = await registration.finish({
    response: req.body,
    challengeToken: req.session.passkey.challengeToken,
    expectedRpId: RP.id,
    expectedOrigin: ORIGIN,
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    expectedUserId: req.user.id,
    requireUserVerification: true,
  });
  // credential.id (base64url) is the primary key; store the record.
  await db.passkeys.insert({
    userId: req.user.id,
    credentialId: credential.id,
    publicKey: credential.publicKeyBase64Url, // the COSE key as a string — safe for any column or JSON
    algorithm: credential.algorithm,
    counter: credential.counter,
    transports: credential.transports,
    userHandle, // the WebAuthn user.id, compared with the assertion's at login
    aaguid,
    deviceType,
    backedUp,
  });
  res.json({ ok: true });
});

// AUTHENTICATION

app.post('/passkey/login/begin', async (req, res) => {
  const { options, challengeToken } = await authentication.begin({
    rpId: RP.id,
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    userVerification: 'required',
    conditional: true, // enables passkey autofill on supporting browsers
  });
  req.session.passkey = { challengeToken };
  res.json(options);
});

app.post('/passkey/login/finish', async (req, res) => {
  const row = await db.passkeys.findByCredentialId(req.body.id);
  const credential = {
    id: row.credentialId, // must equal the assertion's credential id
    userId: row.userId, // the owner — checked against expectedUserId or begin({ userId })
    userHandle: row.userHandle, // saved from registration.finish's `userHandle`
    publicKeyBase64Url: row.publicKey,
    algorithm: row.algorithm,
    counter: row.counter,
  };
  const { newCounter } = await authentication.finish({
    response: req.body,
    challengeToken: req.session.passkey.challengeToken,
    expectedRpId: RP.id,
    expectedOrigin: ORIGIN,
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    credential,
    requireUserVerification: true,
  });
  await db.passkeys.updateCounter(row.credentialId, newCounter);
  // Identify the user from the stored row. The assertion's userHandle is
  // client-supplied and unsigned; never look a user up by it.
  req.session.userId = row.userId;
  res.json({ ok: true });
});
```

## Public API

Two flows, two calls each. Every function throws `PasskeyError` on failure — no `{ ok: false }` returns.

- `registration.begin({ rp, user, challengeSecret, challengeStore, ... })` → `{ options, challengeToken }`
- `registration.finish({ response, challengeToken, expectedRpId, expectedOrigin, ... })` → `{ credential, userHandle, aaguid, deviceType, backedUp, attestation, extensionResults, rpId }`
- `authentication.begin({ rpId, challengeSecret, challengeStore, ... })` → `{ options, challengeToken }`
- `authentication.finish({ response, challengeToken, expectedRpId, expectedOrigin, credential, ... })` → `{ verified, newCounter, cloneWarning, credentialId, userHandle, userHandleVerified, userId, deviceType, backedUp, extensionResults, rpId }`

- `authentication.finish({ ..., resolveCredential })` — instead of `credential`, for usernameless logins
- `relatedOrigins.wellKnown({ origins })` / `relatedOrigins.assertExpectedOrigins({ rpId, expectedOrigin, related })` — [Related Origin Requests](https://w3c.github.io/webauthn/#sctn-related-origins)
- `signal.unknownCredential(...)` / `signal.allAcceptedCredentials(...)` / `signal.currentUserDetails(...)` — payloads for the client's `PublicKeyCredential.signal*()` calls
- `serializeCredential(result, { userId? })` → the JSON-safe record to store; `deserializeCredential(row)` → the `credential` argument of `authentication.finish`

See `web/content/passkey/*.mdx` (or [auth.memet.dev/passkey](https://auth.memet.dev/passkey)) for the full option-by-option breakdown.

## Attestation formats

All seven WebAuthn L3 formats verified out of the box:

| Format               | Spec         | Notes                                                                     |
| -------------------- | ------------ | ------------------------------------------------------------------------- |
| `none`               | §8.7         | Empty attStmt                                                             |
| `packed`             | §8.2         | Self + full x5c; `OU=Authenticator Attestation` + AAGUID ext check        |
| `fido-u2f`           | §8.6         | Legacy U2F; implicit ES256 / P-256                                        |
| `apple`              | §8.8         | Anonymous attestation, nonce extension `1.2.840.113635.100.8.2`           |
| `android-key`        | §8.4         | KeyDescription extension, attestationChallenge check                      |
| `android-safetynet`  | §8.5         | JWS RS256, `attest.android.com` leaf CN, CTS + timestamp checks           |
| `tpm`                | §8.3         | TPM 2.0 TPMT_PUBLIC + TPMS_ATTEST parsing, AIK cert profile               |

`attestation.verified` is `true` only when a certificate chain verified to one of your `trustAnchors`; `none`, packed self and unanchored attestation report `false`. `attestation.trustPath` keeps the detail (`'trust-anchor'`, `'no-anchor'`, `'self'`).

The client picks the `fmt` it sends, so `registration.finish` only runs verifiers you opted into: `none`, packed self attestation (`packed` without `x5c`, which a client may send even under `attestation: 'none'`), plus any format you configured through `trustAnchors` or `attestationOptions`. Pass `allowedAttestationFormats` (an explicit list replaces the default) to accept others, for example `['none', 'packed']` for packed with a certificate chain. It also bounds untrusted input: `maxAttestationObjectBytes` (64 KiB), `maxX5c` (5 certificates) and `maxX5cCertBytes` (4 KiB per certificate).

Trust-anchor chain verification carries the GHSA-6hxq-p678-4hr2 fix — a self-signed cert inside `x5c` cannot bypass RP-supplied anchors. Bundled default root CAs are not shipped (vendor rotation makes pinning risky); pass `trustAnchors` per format if you want the chain check to enforce.

## Subpaths

- `@exortek/passkey/mds` — FIDO MDS3 blob verifier + AAGUID index builder.
- `@exortek/passkey/aaguid` — Offline AAGUID → device name lookup, a baseline of about 20 well-known entries.

## Extensions supported

Registration: `credProps`, `largeBlob`, `prf`, `hmacCreateSecret`, `minPinLength`, `credentialProtectionPolicy`, `appidExclude`.
Authentication: `largeBlob` (read/write), `prf` (eval + evalByCredential), `hmacGetSecret`, `appid`.
Unknown extension keys pass through unchanged.

## Errors

```js
import { PasskeyError, ErrorCode } from '@exortek/passkey';
```

Every code branches on `err.code` and maps to an HTTP status via `err.status`. Full catalogue: `INVALID_ARGUMENT`, `CHALLENGE_MISMATCH`, `CHALLENGE_EXPIRED`, `CHALLENGE_ALREADY_USED`, `CHALLENGE_INVALID`, `STORE_ERROR`, `ORIGIN_MISMATCH`, `RP_ID_MISMATCH`, `CLIENT_DATA_INVALID`, `AUTH_DATA_INVALID`, `USER_VERIFICATION_REQUIRED`, `USER_PRESENCE_REQUIRED`, `BACKUP_ELIGIBLE_REQUIRED`, `BACKED_UP_REQUIRED`, `SIGNATURE_INVALID`, `CREDENTIAL_MISMATCH`, `COUNTER_ROLLBACK`, `PUBLIC_KEY_UNSUPPORTED`, `UNSUPPORTED_ALGORITHM`, `DECODE_ERROR`, `ATTESTATION_INVALID`, `ATTESTATION_TRUST_ANCHOR_MISSING`, `UNSUPPORTED_ATTESTATION_FORMAT`, `EXTENSION_INVALID`, `MDS_BLOB_INVALID`, `MDS_BLOB_STALE`, `MDS_STATUS_REJECTED`, `MDS_METADATA_MISSING`.

## Highlights

- All seven WebAuthn L3 attestation formats.
- WebAuthn L3 hints, Related Origin Requests (`relatedOrigins`), several RP IDs (`rpId` and `expectedRpId` accept string or string[]).
- Conditional UI mediation (`authentication.begin({ conditional: true })` returns `mediation: 'conditional'` for `navigator.credentials.get({ publicKey, mediation })`; field marked `autocomplete="username webauthn"`).
- `registration.finish` reports `residentKey` (`credProps.rk`, request it with `extensions: { credProps: true }`): `true` or `false` as the client reports it, `undefined` when the client does not know.
- Backup-state policy dials (`requireBackedUp`, `requireBackupEligible`).
- SafetyNet CTS toggle, RSA-PSS, EdDSA/Ed25519, ES256/384/512, the RFC 9864 fully-specified ids ESP256 (-9), Ed25519 (-19) and Ed448 (-53) via `supportedAlgorithms`.
- In-house CBOR + COSE + minimal ASN.1/DER — no `@peculiar/asn1-*`, no `cbor-x`, no transitive dep bloat.
- Challenge lifecycle via `@exortek/challenge` (single-use, TTL, method+step binding).
- Framework-agnostic — four functions, no HTTP handler assumptions.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues & discussions:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
