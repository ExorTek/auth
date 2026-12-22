/**
 * The credential record an application stores, as plain JSON-safe values:
 * `serializeCredential` builds it from a `registration.finish` result,
 * `deserializeCredential` turns a stored row back into the `credential`
 * argument of `authentication.finish`.
 */

import { invalidArgument } from './internal/guards.js';
import { decode } from './internal/base64url.js';
import { isObject, isNonEmptyString, isInteger, isString, isBigInt, isArray } from '@exortek/shared/predicates';

/**
 * @typedef {object} CredentialRecord
 * @property {string} id                  credential id, base64url
 * @property {string} [userId]            your id for the owner
 * @property {string} [userHandle]        WebAuthn user.id, base64url
 * @property {string} publicKeyBase64Url  the COSE public key
 * @property {number} algorithm           COSE algorithm id
 * @property {number} counter
 * @property {string[]} [transports]
 * @property {string} [aaguid]
 * @property {boolean} [backupEligible]
 * @property {boolean} [backedUp]
 */

/**
 * @param {Awaited<ReturnType<typeof import('./registration/finish.js').finish>>} result
 *   the `registration.finish` result
 * @param {object} [options]
 * @param {string} [options.userId]  your id for the owner; defaults to the `user.id` passed to `registration.begin`
 * @returns {CredentialRecord}
 */
export function serializeCredential(result, options = {}) {
  if (!isObject(result?.credential) || !isNonEmptyString(result.credential.publicKeyBase64Url)) {
    throw invalidArgument('serializeCredential: expected the result of registration.finish');
  }
  const { credential, userHandle } = result;
  return {
    id: credential.id,
    userId: options.userId ?? (userHandle === undefined ? undefined : decode(userHandle).toString('utf8')),
    userHandle,
    publicKeyBase64Url: credential.publicKeyBase64Url,
    algorithm: credential.algorithm,
    counter: credential.counter,
    transports: credential.transports,
    aaguid: result.aaguid,
    backupEligible: result.deviceType === 'multiDevice',
    backedUp: result.backedUp,
  };
}

/**
 * Databases return 64-bit counter columns as strings or bigints.
 *
 * @param {unknown} counter
 * @returns {number}
 */
function readCounter(counter) {
  const numeric = isBigInt(counter) || (isString(counter) && /^\d+$/.test(counter)) ? Number(counter) : counter;
  if (!isInteger(numeric) || /** @type {number} */ (numeric) < 0) {
    throw invalidArgument('deserializeCredential: counter must be a non-negative integer');
  }
  return /** @type {number} */ (numeric);
}

/**
 * @param {any} row  a stored {@link CredentialRecord}
 * @returns {CredentialRecord}
 */
export function deserializeCredential(row) {
  if (!isObject(row)) {
    throw invalidArgument('deserializeCredential: row must be an object');
  }
  if (!isNonEmptyString(row.id) || !isNonEmptyString(row.publicKeyBase64Url)) {
    throw invalidArgument('deserializeCredential: id and publicKeyBase64Url must be non-empty strings');
  }
  if (!isInteger(row.algorithm)) {
    throw invalidArgument('deserializeCredential: algorithm must be a COSE algorithm id');
  }
  // A NULL column becomes an absent field, not a `null` the ceremony would see.
  return {
    id: row.id,
    userId: row.userId ?? undefined,
    userHandle: row.userHandle ?? undefined,
    publicKeyBase64Url: row.publicKeyBase64Url,
    algorithm: row.algorithm,
    counter: readCounter(row.counter),
    transports: isArray(row.transports) ? row.transports : undefined,
    aaguid: row.aaguid ?? undefined,
    backupEligible: row.backupEligible ?? undefined,
    backedUp: row.backedUp ?? undefined,
  };
}
