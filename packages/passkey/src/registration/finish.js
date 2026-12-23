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

import { ALGORITHMS, DEFAULT_SUPPORTED_ALGORITHMS } from '../cose/key.js';
import { consumePasskeyChallenge, registrationStep } from '../internal/challenge.js';
import {
  assertCeremonyConfig,
  assertCredentialEnvelope,
  ceremonyResult,
  isPositiveLimit,
  sha256,
  verifyClientData,
  verifyRpAndFlags,
  assertKnownOptions,
} from '../internal/ceremony.js';
import { invalidArgument } from '../internal/guards.js';
import { assertMetadataOptions } from './metadata.js';
import { decodeAttestationObject, assertAttestationAllowed, normaliseFormatConfig } from './attestation-object.js';
import { verifyAttestation } from './attestation-verify.js';
import { toCredentialRecord, toRegistrationResult } from './credential-record.js';
import {
  CALLER,
  assertPresentedId,
  assertPresentedIdMatches,
  decodeResponseFields,
  parseAttestedAuthData,
  assertSupportedAlgorithm,
} from './response.js';
import { isObject, isArray, isString, isInteger } from '@exortek/shared/predicates';

export { resolveAttestationOptions } from './attestation-verify.js';

const DEFAULT_MAX_ATTESTATION_OBJECT_BYTES = 64 * 1024;
const DEFAULT_MAX_X5C = 5;
const DEFAULT_MAX_X5C_CERT_BYTES = 4096;

/**
 * Registration-only options, checked before the challenge is consumed.
 *
 * @param {Record<string, unknown>} options
 */
function assertRegistrationConfig(options) {
  const { supportedAlgorithms, allowedAttestationFormats, allowCriticalExtensions } = options;
  if (
    !isArray(supportedAlgorithms) ||
    supportedAlgorithms.length === 0 ||
    !supportedAlgorithms.every(alg => isInteger(alg) && String(alg) in ALGORITHMS)
  ) {
    throw invalidArgument(
      `${CALLER}: supportedAlgorithms must be a non-empty array of supported COSE algorithm ids (${Object.keys(ALGORITHMS).join(', ')})`,
    );
  }
  for (const [name, list] of [
    ['allowedAttestationFormats', allowedAttestationFormats],
    ['allowCriticalExtensions', allowCriticalExtensions],
  ]) {
    if (list !== undefined && !(isArray(list) && list.every(entry => isString(entry) && entry.length > 0))) {
      throw invalidArgument(`${CALLER}: ${name} must be an array of non-empty strings`);
    }
  }
  for (const name of ['maxAttestationObjectBytes', 'maxX5c', 'maxX5cCertBytes']) {
    if (!isPositiveLimit(options[name])) {
      throw invalidArgument(`${CALLER}: ${name} must be a positive integer`);
    }
  }
}

const KNOWN_OPTIONS = new Set([
  'response',
  'challengeToken',
  'expectedRpId',
  'expectedOrigin',
  'challengeSecret',
  'challengeStore',
  'expectedUserId',
  'conditional',
  'requireUserVerification',
  'requireBackupEligible',
  'requireBackedUp',
  'allowCrossOriginCeremony',
  'expectedTopOrigin',
  'allowAnyTopOrigin',
  'supportedAlgorithms',
  'trustAnchors',
  'attestationOptions',
  'requireTrustAnchor',
  'allowedAttestationFormats',
  'maxAttestationObjectBytes',
  'maxX5c',
  'maxX5cCertBytes',
  'metadata',
  'rejectStatuses',
  'requireMetadata',
  'allowCriticalExtensions',
  'allowWeakCertAlgorithms',
  'challengePrefix',
]);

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
 * @param {boolean} [params.conditional=false]
 *   Finish a conditional create started with `begin({ conditional: true })`:
 *   UP may be 0 and `requireUserVerification` defaults to false. Only a
 *   challenge issued as conditional is accepted, and such a challenge is
 *   accepted only here.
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
 *   gated: the default is `'none'`, packed self attestation (`packed`
 *   without `x5c`, which a client may send even under `attestation: 'none'`),
 *   every format the caller configured through `trustAnchors` or
 *   `attestationOptions`, and every chain-bearing format when `metadata` is
 *   given. Pass an explicit list to accept others; it
 *   replaces the default entirely. Anything else fails with
 *   `UNSUPPORTED_ATTESTATION_FORMAT`.
 * @param {number} [params.maxAttestationObjectBytes=65536]
 *   Largest decoded `attestationObject` accepted (the CBOR decoder
 *   itself never reads more than 64 KiB).
 * @param {number} [params.maxX5c=5]  Most certificates in `attStmt.x5c`.
 * @param {number} [params.maxX5cCertBytes=4096]  Largest single `x5c` certificate.
 * @param {Record<string, object>} [params.metadata]
 *   `buildAaguidIndex()` result. When given, the authenticator model is
 *   looked up by AAGUID: a model with any `rejectStatuses` report is
 *   refused (`MDS_STATUS_REJECTED`), and when the statement lists
 *   `attestationRootCertificates` the chain is verified against those
 *   only. The result gains `attestation.metadata: { name, status }`.
 * @param {string[]} [params.rejectStatuses]  Defaults to `COMPROMISED_STATUSES`.
 *   The AAGUID is the client's claim until a chain proves it: without
 *   `requireTrustAnchor` (or `requireMetadata`) this only stops honest clients.
 * @param {boolean} [params.requireMetadata=false]  Refuse an AAGUID the metadata does not list,
 *   and any registration not verified to a trust anchor (`ATTESTATION_TRUST_ANCHOR_MISSING`).
 * @param {string[]} [params.allowCriticalExtensions]
 *   Extra critical-extension OIDs an attestation certificate may carry. A
 *   critical extension that is neither well known nor listed here is refused.
 * @param {boolean} [params.allowWeakCertAlgorithms=false]
 *   Accept attestation certificates refused by default: signed with SHA-1,
 *   MD5, MD4 or MD2 (RSASSA-PSS included, whose hash is in the algorithm
 *   parameters), holding an RSA or RSA-PSS key under 2048 bits, an EC key
 *   off P-256 / P-384 / P-521, or a DSA key.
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
 *   userPresent: boolean,
 *   userVerified: boolean,
 *   authenticatorAttachment: 'platform' | 'cross-platform' | undefined,
 *   deviceType: 'singleDevice' | 'multiDevice',
 *   backedUp: boolean,
 *   attestation: {
 *     format: string,
 *     trustPath: string,
 *     verified: boolean,
 *     aaguidExtensionOk?: boolean,
 *     metadata?: { name: string, status?: string },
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
    conditional = false,
    requireUserVerification = conditional !== true,
    requireBackupEligible = false,
    requireBackedUp = false,
    allowCrossOriginCeremony = false,
    expectedTopOrigin,
    allowAnyTopOrigin = false,
    supportedAlgorithms = DEFAULT_SUPPORTED_ALGORITHMS,
    trustAnchors: trustAnchorsOption = {},
    attestationOptions: attestationOptionsOption = {},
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
  assertKnownOptions(params, KNOWN_OPTIONS, CALLER);
  assertMetadataOptions({ metadata, rejectStatuses, requireMetadata });
  const trustAnchors = normaliseFormatConfig(trustAnchorsOption, 'trustAnchors');
  const attestationOptions = normaliseFormatConfig(attestationOptionsOption, 'attestationOptions');

  assertCredentialEnvelope(response, CALLER);
  assertCeremonyConfig(params, CALLER, ['conditional', 'requireTrustAnchor', 'allowWeakCertAlgorithms']);
  assertRegistrationConfig({
    supportedAlgorithms,
    allowedAttestationFormats,
    allowCriticalExtensions,
    maxAttestationObjectBytes,
    maxX5c,
    maxX5cCertBytes,
  });

  const envelope =
    /** @type {{ id?: string, rawId?: string, response: Record<string, unknown>, clientExtensionResults?: unknown, authenticatorAttachment?: unknown }} */ (
      response
    );
  const presentedId = assertPresentedId(envelope);
  const { clientDataJSON, attestationObjectBytes } = decodeResponseFields(envelope.response, maxAttestationObjectBytes);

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
    step: registrationStep(conditional),
    userId: expectedUserId,
    prefix: challengePrefix,
  });

  const { fmt, authDataBytes, attStmt } = decodeAttestationObject(attestationObjectBytes);
  assertAttestationAllowed({
    fmt,
    attStmt,
    allowedAttestationFormats,
    trustAnchors,
    attestationOptions,
    metadata,
    maxX5c,
    maxX5cCertBytes,
  });

  const authData = parseAttestedAuthData(authDataBytes);
  assertPresentedIdMatches(presentedId, authData.attestedCredentialData.credentialId);
  const rpId = verifyRpAndFlags(
    authData,
    expectedRpId,
    { requireUserPresence: !conditional, requireUserVerification, requireBackupEligible, requireBackedUp },
    CALLER,
  );
  const algorithm = assertSupportedAlgorithm(authData.attestedCredentialData, supportedAlgorithms);

  const attestationReport = verifyAttestation({
    fmt,
    attStmt,
    attestedCredentialData: authData.attestedCredentialData,
    authDataBytes,
    clientDataHash: sha256(clientDataJSON),
    trustAnchors,
    attestationOptions,
    requireTrustAnchor,
    metadata,
    rejectStatuses,
    requireMetadata,
    allowCriticalExtensions,
    allowWeakCertAlgorithms,
  });

  const credential = toCredentialRecord({ authData, algorithm, transports: envelope.response.transports });
  const ceremony = ceremonyResult({
    authData,
    clientData,
    clientExtensionResults: envelope.clientExtensionResults,
    authenticatorAttachment: envelope.authenticatorAttachment,
    rpId,
  });

  return toRegistrationResult({
    credential,
    attestedCredentialData: authData.attestedCredentialData,
    challengeUserId,
    attestationReport,
    ceremony,
  });
}
