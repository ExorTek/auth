/**
 * `registration.finish` — verify a `PublicKeyCredential` returned
 * from `navigator.credentials.create()`.
 *
 * Steps (WebAuthn L3 §7.1):
 *   1. base64url-decode the response fields
 *   2. consume the challenge token (single-use)
 *   3. parse clientDataJSON, check type / challenge / origin
 *   4. parse attestationObject, split into fmt / authData / attStmt
 *   5. verify RP ID hash (support related origins)
 *   6. enforce flag policy (UP always, plus caller's dials)
 *   7. dispatch on `fmt`, verify attestation
 *   8. compile the credential record for storage
 */

import * as base64url from '../internal/base64url.js';
import { decode } from '../cbor/decode.js';
import { parseAuthData } from '../webauthn/auth-data.js';
import { importCoseKey, COSE_LABEL, DEFAULT_SUPPORTED_ALGORITHMS } from '../cose/key.js';
import { consumePasskeyChallenge } from '../internal/challenge.js';
import { getVerifier, normaliseFmtKey, KNOWN_FORMATS } from '../attestation/index.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import {
  assertCeremonyConfig,
  assertCredentialEnvelope,
  ceremonyResult,
  decodeB64uField,
  sha256,
  verifyClientData,
  verifyRpAndFlags,
} from '../internal/ceremony.js';
import { invalidArgument, attestationInvalid } from '../internal/guards.js';
import { applyMetadata, assertMetadataOptions } from './metadata.js';
import { COMPROMISED_STATUSES } from '../mds.js';
import { isString, isArray, isObject } from '@exortek/shared/predicates';

/**
 * Resolve the per-format options blob a caller supplied via
 * `attestationOptions`. The value at `attestationOptions[fmt]` wins;
 * a hyphen-stripped key (`androidsafetynet` for `android-safetynet`)
 * is accepted as a fallback for callers who prefer a single-word
 * config name. Returns an empty object when nothing matches.
 *
 * Exported for tests — the real code path calls this once per verify.
 *
 * @param {string} fmt
 * @param {Record<string, Record<string, unknown>> | undefined} attestationOptions
 * @returns {Record<string, unknown>}
 */
export function resolveAttestationOptions(fmt, attestationOptions) {
  if (!attestationOptions) {
    return {};
  }
  return attestationOptions[fmt] ?? attestationOptions[normaliseFmtKey(fmt)] ?? {};
}

const CALLER = 'registration.finish';
const DEFAULT_MAX_ATTESTATION_OBJECT_BYTES = 64 * 1024;
const DEFAULT_MAX_X5C = 5;
const DEFAULT_MAX_X5C_CERT_BYTES = 4096;

/**
 * @param {string[] | undefined} explicit
 * @param {Record<string, unknown>} trustAnchors
 * @param {Record<string, unknown>} attestationOptions
 * @returns {Set<string>}
 */
function resolveAllowedFormats(explicit, trustAnchors, attestationOptions) {
  if (isArray(explicit)) {
    return new Set(explicit);
  }
  const allowed = new Set(['none']);
  for (const key of [...Object.keys(trustAnchors ?? {}), ...Object.keys(attestationOptions ?? {})]) {
    allowed.add(key);
    // Config keys may drop the dash (`fidou2f`); the wire fmt keeps it.
    for (const fmt of KNOWN_FORMATS) {
      if (normaliseFmtKey(fmt) === key) {
        allowed.add(fmt);
      }
    }
  }
  return allowed;
}

/**
 * @param {unknown} x5c
 * @param {number} maxCount
 * @param {number} maxCertBytes
 */
function assertX5cBounds(x5c, maxCount, maxCertBytes) {
  if (!isArray(x5c)) {
    return;
  }
  if (x5c.length > maxCount) {
    throw attestationInvalid(
      `registration.finish: attStmt.x5c has ${x5c.length} certificates, over the limit of ${maxCount}`,
    );
  }
  for (const cert of x5c) {
    if (cert instanceof Uint8Array && cert.byteLength > maxCertBytes) {
      throw attestationInvalid(
        `registration.finish: an x5c certificate is ${cert.byteLength} bytes, over the limit of ${maxCertBytes}`,
      );
    }
  }
}

/**
 * @param {object} params
 * @param {object} params.response
 *   The `PublicKeyCredential` shape the browser produced, with
 *   base64url-encoded fields (JSON-transport form):
 *     { id, rawId, type: 'public-key',
 *       response: { clientDataJSON, attestationObject, transports? },
 *       clientExtensionResults? }
 * @param {string} params.challengeToken
 * @param {string | string[]} params.expectedRpId
 * @param {string | string[] | RegExp} params.expectedOrigin
 *   A RegExp must match the whole origin (it is anchored implicitly).
 * @param {string | Buffer} params.challengeSecret
 * @param {import('@exortek/challenge').IncrStore} params.challengeStore
 * @param {string} [params.expectedUserId]
 * @param {boolean} [params.requireUserVerification=true]
 * @param {boolean} [params.requireBackupEligible=false]
 * @param {boolean} [params.requireBackedUp=false]
 * @param {boolean} [params.allowCrossOriginCeremony=false]
 * @param {string | string[]} [params.expectedTopOrigin]
 *   Pages allowed to embed your RP. Required when a cross-origin ceremony
 *   is accepted; the response's `topOrigin` must equal one of them.
 * @param {boolean} [params.allowAnyTopOrigin=false]
 *   Skip the `expectedTopOrigin` check (any page may embed your RP).
 *   Opt in to accepting `clientDataJSON.crossOrigin === true`. Off by
 *   default: WebAuthn L3 §7.1 step 12 lets the RP set policy, and
 *   most deployments should not accept cross-origin registration
 *   ceremonies.
 * @param {number[]} [params.supportedAlgorithms]
 * @param {Record<string, Array<unknown>>} [params.trustAnchors]
 *   Per-format trust anchor arrays; each entry is a certificate
 *   accepted by `x509/chain.toCertificate` (PEM string / DER / X509).
 * @param {Record<string, Record<string, unknown>>} [params.attestationOptions]
 *   Per-format extra options, keyed by format name (same convention as
 *   `trustAnchors`). Passed verbatim to the format's verifier — used
 *   today by `android-safetynet` (`enforceCtsCheck`,
 *   `timestampWindowMs`, `now`); new formats add knobs here without
 *   further signature changes.
 * @param {boolean} [params.requireTrustAnchor=false]
 *   When true, reject a chain-bearing attestation format that resolved
 *   to `trustPath: 'no-anchor'` (i.e. the caller supplied no anchors
 *   for it). Turns the "attestation silently unverified" footgun into
 *   an explicit `ATTESTATION_TRUST_ANCHOR_MISSING`. `none` and packed
 *   self-attestation are unaffected. Leave false for the passkey common
 *   case (`attestation: 'none'`).
 * @param {string[]} [params.allowedAttestationFormats]
 *   Attestation formats `fmt` may name. The client picks `fmt`, so it is
 *   gated: the default is `['none']` plus every format the caller
 *   configured through `trustAnchors` or `attestationOptions`. Pass an
 *   explicit list to accept others (for example `['packed']` for self
 *   attestation). Anything else fails with `UNSUPPORTED_ATTESTATION_FORMAT`.
 * @param {number} [params.maxAttestationObjectBytes=65536]
 *   Largest decoded `attestationObject` accepted (the CBOR decoder
 *   itself never reads more than 64 KiB).
 * @param {number} [params.maxX5c=5]  Most certificates in `attStmt.x5c`.
 * @param {number} [params.maxX5cCertBytes=4096]  Largest single `x5c` certificate.
 * @param {Record<string, object>} [params.metadata]
 *   `buildAaguidIndex()` result. When given, the authenticator model is
 *   looked up by AAGUID: a model with any `rejectStatuses` report is
 *   refused (`MDS_STATUS_REJECTED`), and the statement's
 *   `attestationRootCertificates` are added to the trust anchors for the
 *   attestation format.
 * @param {string[]} [params.rejectStatuses]  Defaults to `COMPROMISED_STATUSES`.
 * @param {boolean} [params.requireMetadata=false]  Refuse an AAGUID the metadata does not list.
 * @param {string[]} [params.allowCriticalExtensions]
 *   Extra critical-extension OIDs an attestation certificate may carry. A
 *   critical extension that is neither well known nor listed here is refused.
 * @param {boolean} [params.allowWeakCertAlgorithms=false]
 *   Accept attestation certificates signed with SHA-1 / MD5 or holding an
 *   RSA key under 2048 bits (refused by default).
 * @param {string} [params.challengePrefix]
 * @returns {Promise<{
 *   credential: {
 *     id: string,
 *     idBytes: Uint8Array,
 *     publicKey: import('node:crypto').KeyObject,
 *     publicKeyJwk: Record<string, unknown>,
 *     publicKeyCose: Map<unknown, unknown>,
 *     publicKeyBytes: Uint8Array,
 *     publicKeyBase64Url: string,
 *     algorithm: number,
 *     counter: number,
 *     transports?: string[],
 *   },
 *   userHandle: string | undefined,
 *   residentKey: boolean | undefined,
 *   aaguid: string,
 *   deviceType: 'singleDevice' | 'multiDevice',
 *   backedUp: boolean,
 *   attestation: {
 *     format: string,
 *     trustPath: string,
 *     verified: boolean,
 *     aaguidExtensionOk?: boolean,
 *     tpm?: { manufacturer?: string, model?: string, firmwareVersion?: string },
 *     certChain?: import('node:crypto').X509Certificate[],
 *   },
 *   extensionResults: { client: object, authenticator: object },
 *   clientData: { origin: string, crossOrigin: boolean, topOrigin: string | undefined },
 *   rpId: string,
 * }>}
 */
export async function finish(params) {
  if (!isObject(params)) {
    throw invalidArgument('registration.finish: options object required');
  }
  const {
    response,
    challengeToken,
    expectedRpId,
    expectedOrigin,
    challengeSecret,
    challengeStore,
    expectedUserId,
    requireUserVerification = true,
    requireBackupEligible = false,
    requireBackedUp = false,
    allowCrossOriginCeremony = false,
    expectedTopOrigin,
    allowAnyTopOrigin = false,
    supportedAlgorithms = DEFAULT_SUPPORTED_ALGORITHMS,
    trustAnchors = {},
    attestationOptions = {},
    requireTrustAnchor = false,
    allowedAttestationFormats,
    maxAttestationObjectBytes = DEFAULT_MAX_ATTESTATION_OBJECT_BYTES,
    maxX5c = DEFAULT_MAX_X5C,
    maxX5cCertBytes = DEFAULT_MAX_X5C_CERT_BYTES,
    metadata,
    rejectStatuses,
    requireMetadata,
    allowCriticalExtensions,
    allowWeakCertAlgorithms,
    challengePrefix,
  } = params;
  assertMetadataOptions({ metadata, rejectStatuses, requireMetadata });

  assertCredentialEnvelope(response, CALLER);
  assertCeremonyConfig({ challengeToken, expectedRpId, expectedOrigin }, CALLER);

  const envelope = /** @type {{ response: Record<string, unknown>, clientExtensionResults?: unknown }} */ (response);
  const clientDataJSON = decodeB64uField(envelope.response.clientDataJSON, 'clientDataJSON', CALLER);
  const attestationObjectBytes = decodeB64uField(envelope.response.attestationObject, 'attestationObject', CALLER);
  if (attestationObjectBytes.byteLength > maxAttestationObjectBytes) {
    throw attestationInvalid(
      `registration.finish: attestationObject is ${attestationObjectBytes.byteLength} bytes, over the ${maxAttestationObjectBytes}-byte limit`,
    );
  }

  const clientData = verifyClientData(
    {
      clientDataJSON,
      expectedType: 'webauthn.create',
      expectedOrigin,
      allowCrossOriginCeremony,
      expectedTopOrigin,
      allowAnyTopOrigin,
    },
    CALLER,
  );

  // Consume challenge — verifies signature, TTL, single-use, method
  // + step bindings, plus jti match with clientData.challenge.
  const { userId: challengeUserId } = await consumePasskeyChallenge({
    challengeToken,
    challengeBase64UrlFromClient: clientData.challengeBase64Url,
    secret: challengeSecret,
    store: challengeStore,
    step: 'register',
    userId: expectedUserId,
    prefix: challengePrefix,
  });

  // Attestation object
  let attestationObject;
  try {
    attestationObject = decode(attestationObjectBytes);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      `registration.finish: attestationObject CBOR: ${/** @type {Error} */ (err).message}`,
    );
  }
  if (!(attestationObject instanceof Map)) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, 'registration.finish: attestationObject must be a CBOR map');
  }
  const fmt = attestationObject.get('fmt');
  const authDataBytes = attestationObject.get('authData');
  const attStmt = attestationObject.get('attStmt');
  if (!isString(fmt) || fmt.length === 0) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: attestationObject.fmt missing or not a string',
    );
  }
  if (!(authDataBytes instanceof Uint8Array)) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: attestationObject.authData missing or not bytes',
    );
  }
  if (!(attStmt instanceof Map)) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: attestationObject.attStmt missing or not a CBOR map',
    );
  }

  // The client chose `fmt`; only run verifiers the RP opted into, and
  // bound the certificate input before any verifier parses it.
  const allowedFormats = resolveAllowedFormats(allowedAttestationFormats, trustAnchors, attestationOptions);
  if (!allowedFormats.has(fmt)) {
    throw new PasskeyError(
      ErrorCode.UNSUPPORTED_ATTESTATION_FORMAT,
      `registration.finish: attestation format "${fmt}" is not allowed (allowed: ${[...allowedFormats].join(', ')}); ` +
        'pass allowedAttestationFormats to accept it',
    );
  }
  assertX5cBounds(attStmt.get('x5c'), maxX5c, maxX5cCertBytes);

  const authData = parseAuthData(authDataBytes);
  if (!authData.attestedCredentialData) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: authenticator data has no attested credential data (AT flag not set)',
    );
  }

  const rpId = verifyRpAndFlags(
    authData,
    expectedRpId,
    { requireUserVerification, requireBackupEligible, requireBackedUp },
    CALLER,
  );

  // Algorithm allowlist
  const credAlg = /** @type {number} */ (authData.attestedCredentialData.credentialPublicKey.get(COSE_LABEL.ALG));
  if (!supportedAlgorithms.includes(credAlg)) {
    throw new PasskeyError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `registration.finish: credential algorithm ${credAlg} is not in supportedAlgorithms [${supportedAlgorithms.join(', ')}]`,
    );
  }

  // Attestation verification
  const clientDataHash = sha256(clientDataJSON);
  const verifier = getVerifier(fmt);
  /** @type {Array<unknown> | undefined} */
  let anchorsForFormat = trustAnchors[fmt] ?? trustAnchors[normaliseFmtKey(fmt)];
  if (metadata !== undefined) {
    ({ anchors: anchorsForFormat } = applyMetadata({
      metadata,
      aaguid: authData.attestedCredentialData.aaguidString,
      trustAnchors: anchorsForFormat,
      rejectStatuses: rejectStatuses ?? COMPROMISED_STATUSES,
      requireMetadata: requireMetadata === true,
    }));
  }
  const formatOptions = resolveAttestationOptions(fmt, attestationOptions);
  let attestationReport;
  try {
    attestationReport = verifier({
      allowCriticalExtensions,
      allowWeakCertAlgorithms,
      ...formatOptions,
      // The resolved anchors (`trustAnchors` plus metadata roots) and what the
      // authenticator sent go last: options never replace them.
      trustAnchors: anchorsForFormat ?? formatOptions.trustAnchors,
      attStmt,
      authDataBytes,
      clientDataHash,
      attestedCredentialData: authData.attestedCredentialData,
    });
  } catch (err) {
    if (err instanceof PasskeyError) {
      throw err;
    }
    // Attacker-shaped input can make OpenSSL throw its own errors.
    throw attestationInvalid(
      `registration.finish: attestation format "${fmt}" could not be verified (${/** @type {Error} */ (err).message})`,
      { cause: err },
    );
  }

  // Trust-anchor policy. Only a certificate chain verified to a caller-
  // supplied root proves anything about the authenticator's make; every
  // other outcome — an unanchored chain (`'no-anchor'`), `packed` self
  // attestation (`'self'`, signed by the credential key itself) and
  // `none` — proves nothing. `requireTrustAnchor` therefore accepts only
  // `'trust-anchor'`; without it, unanchored attestation is accepted.
  if (requireTrustAnchor && attestationReport.trustPath !== 'trust-anchor') {
    throw new PasskeyError(
      ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING,
      `registration.finish: attestation format "${fmt}" was not verified against any trust anchor ` +
        `(pass trustAnchors["${fmt}"], or drop requireTrustAnchor to accept unanchored attestation)`,
    );
  }

  // Import credential public key so callers get a Node KeyObject
  // ready for signature verify without re-decoding COSE bytes.
  let importedKey;
  try {
    importedKey = importCoseKey(authData.attestedCredentialData.credentialPublicKey);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `registration.finish: credential public key could not be imported (${/** @type {Error} */ (err).message})`,
    );
  }

  const result = ceremonyResult({
    authData,
    clientData,
    clientExtensionResults: envelope.clientExtensionResults,
    rpId,
  });

  return {
    credential: {
      id: base64url.encode(authData.attestedCredentialData.credentialId),
      idBytes: authData.attestedCredentialData.credentialId,
      publicKey: importedKey.publicKey,
      publicKeyJwk: importedKey.jwk,
      publicKeyCose: authData.attestedCredentialData.credentialPublicKey,
      // The JSON-safe forms: store `publicKeyBase64Url` (a string) and pass it
      // back to authentication.finish as `credential.publicKeyBase64Url`.
      publicKeyBytes: authData.attestedCredentialData.credentialPublicKeyBytes,
      publicKeyBase64Url: base64url.encode(authData.attestedCredentialData.credentialPublicKeyBytes),
      algorithm: credAlg,
      counter: authData.signCount,
      transports: isArray(envelope.response.transports)
        ? /** @type {string[]} */ (envelope.response.transports)
        : undefined,
    },
    // The WebAuthn user.id begin() encoded: store it with the credential
    // and pass it back to authentication.finish as credential.userHandle.
    userHandle: challengeUserId === undefined ? undefined : base64url.encode(new TextEncoder().encode(challengeUserId)),
    aaguid: authData.attestedCredentialData.aaguidString,
    // `verified` is true only when a caller-supplied trust anchor vouched for
    // the authenticator; `none`, self and unanchored attestation prove nothing.
    attestation: { ...attestationReport, verified: attestationReport.trustPath === 'trust-anchor' },
    // `credProps.rk`, as the client reports it: whether this is a discoverable
    // credential. Unsigned; use it for UI, not for policy.
    residentKey: /** @type {any} */ (result.extensionResults.client).credProps?.rk,
    ...result,
  };
}
