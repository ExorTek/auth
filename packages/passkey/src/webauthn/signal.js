/**
 * WebAuthn L3 Signal API payloads (§5.1.10). The server builds them, your
 * client passes each to the matching `PublicKeyCredential.signal*()` method so
 * the passkey provider can hide deleted credentials and refresh account names.
 *
 * `userId` is your own user id, the `user.id` given to `registration.begin`;
 * it is encoded here the same way.
 */

import { encode } from '../internal/base64url.js';
import { invalidArgument } from '../internal/guards.js';
import { isArray, isObject, isString, isNonEmptyString } from '@exortek/shared/predicates';

const BASE64URL = /^[A-Za-z0-9_-]+$/;

/**
 * @param {any} options
 * @param {string} caller
 */
function assertRpId(options, caller) {
  if (!isObject(options) || !isNonEmptyString(options.rpId)) {
    throw invalidArgument(`${caller}: rpId is required`);
  }
}

/**
 * @param {unknown} id  base64url string or bytes
 * @param {string} name
 * @returns {string}
 */
function credentialIdOf(id, name) {
  if (id instanceof Uint8Array && id.byteLength > 0) {
    return encode(id);
  }
  if (isString(id) && BASE64URL.test(/** @type {string} */ (id))) {
    return /** @type {string} */ (id);
  }
  throw invalidArgument(`${name} must be a base64url string or non-empty bytes`);
}

/**
 * @param {unknown} userId
 * @param {string} caller
 */
function userHandleOf(userId, caller) {
  if (!isNonEmptyString(userId)) {
    throw invalidArgument(`${caller}: userId must be a non-empty string`);
  }
  return encode(new TextEncoder().encode(/** @type {string} */ (userId)));
}

/**
 * For `signalUnknownCredential`: the browser presented a credential you do not
 * know, usually right after `authentication.finish` could not find it.
 *
 * @param {{ rpId: string, credentialId: string | Uint8Array }} options
 */
export function unknownCredential(options) {
  const caller = 'signal.unknownCredential';
  assertRpId(options, caller);
  return { rpId: options.rpId, credentialId: credentialIdOf(options.credentialId, `${caller}.credentialId`) };
}

/**
 * For `signalAllAcceptedCredentials`: the complete list of the user's
 * registered credentials. The provider may remove any it holds that is not
 * listed, so never send a partial list; only send it to that signed-in user.
 *
 * @param {{ rpId: string, userId: string, credentialIds: Array<string | Uint8Array> }} options
 */
export function allAcceptedCredentials(options) {
  const caller = 'signal.allAcceptedCredentials';
  assertRpId(options, caller);
  const userId = userHandleOf(options.userId, caller);
  if (!isArray(options.credentialIds)) {
    throw invalidArgument(`${caller}: credentialIds must be an array`);
  }
  return {
    rpId: options.rpId,
    userId,
    allAcceptedCredentialIds: options.credentialIds.map((id, i) => credentialIdOf(id, `${caller}.credentialIds[${i}]`)),
  };
}

/**
 * For `signalCurrentUserDetails`: the account's current name and display name.
 *
 * @param {{ rpId: string, userId: string, name: string, displayName: string }} options
 */
export function currentUserDetails(options) {
  const caller = 'signal.currentUserDetails';
  assertRpId(options, caller);
  const userId = userHandleOf(options.userId, caller);
  if (!isString(options.name) || !isString(options.displayName)) {
    throw invalidArgument(`${caller}: name and displayName must be strings`);
  }
  return { rpId: options.rpId, userId, name: options.name, displayName: options.displayName };
}
