/**
 * Response-side checks of `registration.finish`: decoding the signed blobs
 * and validating the credential the authenticator data carries.
 */

import { parseAuthData } from '../webauthn/auth-data.js';
import { COSE_LABEL } from '../cose/key.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { decodeB64uField } from '../internal/ceremony.js';
import { attestationInvalid } from '../internal/guards.js';

export const CALLER = 'registration.finish';

/**
 * base64url-decode the two signed blobs of the response.
 *
 * @param {Record<string, unknown>} fields  `response.response`
 * @param {number} maxAttestationObjectBytes
 */
export function decodeResponseFields(fields, maxAttestationObjectBytes) {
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
