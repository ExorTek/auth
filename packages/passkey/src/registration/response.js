/**
 * Response-side checks of `registration.finish`: decoding the signed blobs
 * and validating the credential the authenticator data carries.
 */

import { parseAuthData } from '../webauthn/auth-data.js';
import { COSE_LABEL } from '../cose/key.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { decodeB64uField, FIELD_LIMITS } from '../internal/ceremony.js';
import { attestationInvalid, invalidArgument } from '../internal/guards.js';
import * as base64url from '../internal/base64url.js';
import { isString } from '@exortek/shared/predicates';

export const CALLER = 'registration.finish';

/**
 * base64url-decode the two signed blobs of the response.
 *
 * @param {Record<string, unknown>} fields  `response.response`
 * @param {number} maxAttestationObjectBytes
 */
export function decodeResponseFields(fields, maxAttestationObjectBytes) {
  const clientDataJSON = decodeB64uField(fields.clientDataJSON, 'clientDataJSON', CALLER, FIELD_LIMITS.clientDataJSON);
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
export function parseAttestedAuthData(authDataBytes) {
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
 * The response must name the credential it registers, and that id must be
 * the one in the signed authenticator data: the client's `id` / `rawId` are
 * otherwise only compared with each other.
 *
 * @param {{ id?: string, rawId?: string }} envelope
 * @returns {string} the presented id
 */
export function assertPresentedId(envelope) {
  const presented = envelope.rawId ?? envelope.id;
  if (!isString(presented)) {
    throw invalidArgument(`${CALLER}: response.id (the base64url credential id) is required`);
  }
  return presented;
}

/**
 * @param {string} presentedId
 * @param {Uint8Array} credentialId  from the attested credential data
 */
export function assertPresentedIdMatches(presentedId, credentialId) {
  if (presentedId !== base64url.encode(credentialId)) {
    throw new PasskeyError(
      ErrorCode.CREDENTIAL_MISMATCH,
      `${CALLER}: response.id does not match the credential id in the authenticator data`,
    );
  }
}

/**
 * @param {import('../webauthn/auth-data.js').AttestedCredentialData} attestedCredentialData
 * @param {number[] | readonly number[]} supportedAlgorithms
 * @returns {number} the credential key's COSE algorithm
 */
export function assertSupportedAlgorithm(attestedCredentialData, supportedAlgorithms) {
  const credAlg = /** @type {number} */ (attestedCredentialData.credentialPublicKey.get(COSE_LABEL.ALG));
  if (!supportedAlgorithms.includes(credAlg)) {
    throw new PasskeyError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `registration.finish: credential algorithm ${credAlg} is not in supportedAlgorithms [${supportedAlgorithms.join(', ')}]`,
    );
  }
  return credAlg;
}
