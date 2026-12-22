/**
 * The credential record `registration.finish` hands the caller to store.
 */

import * as base64url from '../internal/base64url.js';
import { importCoseKey } from '../cose/key.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { isArray } from '@exortek/shared/predicates';

/**
 * Import the credential public key so callers get a Node KeyObject ready for
 * signature verify without re-decoding COSE bytes.
 *
 * @param {object} params
 * @param {import('../webauthn/auth-data.js').ParsedAuthData & {
 *   attestedCredentialData: import('../webauthn/auth-data.js').AttestedCredentialData,
 * }} params.authData
 * @param {number} params.algorithm  COSE id of the credential key
 * @param {unknown} params.transports  as the client reported them
 */
export function toCredentialRecord({ authData, algorithm, transports }) {
  const { attestedCredentialData } = authData;
  let importedKey;
  try {
    importedKey = importCoseKey(attestedCredentialData.credentialPublicKey);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `registration.finish: credential public key could not be imported (${/** @type {Error} */ (err).message})`,
    );
  }
  return {
    id: base64url.encode(attestedCredentialData.credentialId),
    idBytes: attestedCredentialData.credentialId,
    publicKey: importedKey.publicKey,
    publicKeyJwk: importedKey.jwk,
    publicKeyCose: attestedCredentialData.credentialPublicKey,
    // The JSON-safe forms: store `publicKeyBase64Url` (a string) and pass it
    // back to authentication.finish as `credential.publicKeyBase64Url`.
    publicKeyBytes: attestedCredentialData.credentialPublicKeyBytes,
    publicKeyBase64Url: base64url.encode(attestedCredentialData.credentialPublicKeyBytes),
    algorithm,
    counter: authData.signCount,
    transports: isArray(transports) ? /** @type {string[]} */ (transports) : undefined,
  };
}

/**
 * @param {object} params
 * @param {ReturnType<typeof toCredentialRecord>} params.credential
 * @param {import('../webauthn/auth-data.js').AttestedCredentialData} params.attestedCredentialData
 * @param {string | undefined} params.challengeUserId  the user the challenge was issued for
 * @param {ReturnType<typeof import('./attestation-verify.js').verifyAttestation>} params.attestationReport
 * @param {ReturnType<typeof import('../internal/ceremony.js').ceremonyResult>} params.ceremony
 */
export function toRegistrationResult({
  credential,
  attestedCredentialData,
  challengeUserId,
  attestationReport,
  ceremony,
}) {
  return {
    credential,
    // The WebAuthn user.id begin() encoded: store it with the credential
    // and pass it back to authentication.finish as credential.userHandle.
    userHandle: challengeUserId === undefined ? undefined : base64url.encode(new TextEncoder().encode(challengeUserId)),
    aaguid: attestedCredentialData.aaguidString,
    // `verified` is true only when a caller-supplied trust anchor vouched for
    // the authenticator; `none`, self and unanchored attestation prove nothing.
    attestation: { ...attestationReport, verified: attestationReport.trustPath === 'trust-anchor' },
    // `credProps.rk`, as the client reports it: whether this is a discoverable
    // credential. Unsigned; use it for UI, not for policy.
    residentKey: /** @type {any} */ (ceremony.extensionResults.client).credProps?.rk,
    ...ceremony,
  };
}
