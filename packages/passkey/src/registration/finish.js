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

import { parseAuthData } from '../webauthn/auth-data.js';
import { COSE_LABEL, DEFAULT_SUPPORTED_ALGORITHMS } from '../cose/key.js';
import { consumePasskeyChallenge } from '../internal/challenge.js';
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
import { assertMetadataOptions } from './metadata.js';
import { decodeAttestationObject, assertAttestationAllowed } from './attestation-object.js';
import { verifyAttestation } from './attestation-verify.js';
import { toCredentialRecord, toRegistrationResult } from './credential-record.js';
import { isObject } from '@exortek/shared/predicates';

export { resolveAttestationOptions } from './attestation-verify.js';

const CALLER = 'registration.finish';
const DEFAULT_MAX_ATTESTATION_OBJECT_BYTES = 64 * 1024;
const DEFAULT_MAX_X5C = 5;
const DEFAULT_MAX_X5C_CERT_BYTES = 4096;

/**
 * base64url-decode the two signed blobs of the response.
 *
 * @param {Record<string, unknown>} fields  `response.response`
 * @param {number} maxAttestationObjectBytes
 */
function decodeResponseFields(fields, maxAttestationObjectBytes) {
  const clientDataJSON = decodeB64uField(fields.clientDataJSON, 'clientDataJSON', CALLER);
  const attestationObjectBytes = decodeB64uField(fields.attestationObject, 'attestationObject', CALLER);
  if (attestationObjectBytes.byteLength > maxAttestationObjectBytes) {
    throw attestationInvalid(
      `registration.finish: attestationObject is ${attestationObjectBytes.byteLength} bytes, over the ${maxAttestationObjectBytes}-byte limit`,
    );
  }
  return { clientDataJSON, attestationObjectBytes };
}

/**
 * Registration authenticator data must carry the new credential.
 *
 * @param {Uint8Array} authDataBytes
 */
function parseAttestedAuthData(authDataBytes) {
  const authData = parseAuthData(authDataBytes);
  const { attestedCredentialData } = authData;
  if (!attestedCredentialData) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: authenticator data has no attested credential data (AT flag not set)',
    );
  }
  return { ...authData, attestedCredentialData };
}

/**
 * @param {import('../webauthn/auth-data.js').AttestedCredentialData} attestedCredentialData
 * @param {number[] | readonly number[]} supportedAlgorithms
 * @returns {number} the credential key's COSE algorithm
 */
function assertSupportedAlgorithm(attestedCredentialData, supportedAlgorithms) {
  const credAlg = /** @type {number} */ (attestedCredentialData.credentialPublicKey.get(COSE_LABEL.ALG));
  if (!supportedAlgorithms.includes(credAlg)) {
    throw new PasskeyError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `registration.finish: credential algorithm ${credAlg} is not in supportedAlgorithms [${supportedAlgorithms.join(', ')}]`,
    );
  }
  return credAlg;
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
    step: 'register',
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
    maxX5c,
    maxX5cCertBytes,
  });

  const authData = parseAttestedAuthData(authDataBytes);
  const rpId = verifyRpAndFlags(
    authData,
    expectedRpId,
    { requireUserVerification, requireBackupEligible, requireBackedUp },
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
