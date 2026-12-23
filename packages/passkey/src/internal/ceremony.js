/**
 * The steps `registration` and `authentication` share (WebAuthn L3 §7.1 /
 * §7.2), so both flows apply the same checks in the same words.
 *
 * `caller` is the public function name used as the message prefix
 * (`registration.finish`, `authentication.begin`, …).
 */

import { createHash } from 'node:crypto';
import * as base64url from './base64url.js';
import { invalidArgument } from './guards.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { parseClientData } from '../webauthn/client-data.js';
import { assertTopOrigin, matchesOrigin } from '../webauthn/origin-check.js';
import { matchRpId } from '../webauthn/rp-id-match.js';
import { enforceFlags, deviceTypeFromFlags } from '../webauthn/flags.js';
import { readClientExtensionResults, readAuthenticatorExtensions } from '../webauthn/extensions.js';
import {
  isString,
  isArray,
  isObject,
  isFunction,
  isInteger,
  isBoolean,
  isUint8Array,
} from '@exortek/shared/predicates';

const HINT_VALUES = new Set(['security-key', 'client-device', 'hybrid']);
const ATTACHMENTS = new Set(['platform', 'cross-platform']);
const DEFAULT_TIMEOUT_MS = 60_000;
export const DEFAULT_CHALLENGE_TTL = '5m';

/** @param {Uint8Array} bytes */
export function sha256(bytes) {
  return new Uint8Array(createHash('sha256').update(bytes).digest());
}

/**
 * Largest decoded size of each response field. The HTTP body limit of the
 * application is the only other bound, and these values are decoded, parsed
 * and hashed before the signature fails. `userHandle` is at most 64 bytes
 * (WebAuthn L3 §5.4.3); a credential id at most 1,023 (§5.8.3).
 */
export const FIELD_LIMITS = Object.freeze({
  clientDataJSON: 4096,
  authenticatorData: 66_000,
  signature: 2048,
  userHandle: 64,
});

/** A credential id: base64url of 1 to 1,023 bytes. */
const CREDENTIAL_ID = /^[A-Za-z0-9_-]{1,1364}$/;

/**
 * @param {unknown} value
 * @param {string} field  path under `response`
 * @param {string} caller
 * @param {number} [maxBytes]  largest decoded size accepted
 * @returns {Uint8Array}
 */
export function decodeB64uField(value, field, caller, maxBytes) {
  if (!isString(value) || value.length === 0) {
    throw invalidArgument(`${caller}: response.${field} must be a base64url string`);
  }
  // Refuse on the encoded length first, so an oversized value is not decoded.
  if (maxBytes !== undefined && value.length > Math.ceil((maxBytes * 4) / 3)) {
    throw invalidArgument(`${caller}: response.${field} is over the ${maxBytes}-byte limit`);
  }
  let bytes;
  try {
    bytes = new Uint8Array(base64url.decode(value));
  } catch (err) {
    throw invalidArgument(
      `${caller}: response.${field} is not valid base64url (${/** @type {Error} */ (err).message})`,
      { cause: err },
    );
  }
  if (maxBytes !== undefined && bytes.byteLength > maxBytes) {
    throw invalidArgument(`${caller}: response.${field} is over the ${maxBytes}-byte limit`);
  }
  return bytes;
}

/**
 * @param {any} response  the `PublicKeyCredential` JSON
 * @param {string} caller
 */
export function assertCredentialEnvelope(response, caller) {
  if (!isObject(response) || !response.response) {
    throw invalidArgument(`${caller}: response must be a WebAuthn PublicKeyCredential-shaped object`);
  }
  if (response.type !== undefined && response.type !== 'public-key') {
    // The value is attacker JSON: an object whose toString is not callable
    // would make a template literal throw a TypeError, so it is not quoted.
    throw invalidArgument(`${caller}: response.type must be 'public-key'`);
  }
  // A non-string id would otherwise reach the result, the resolver or a
  // document-store filter as a client-chosen object.
  for (const field of ['id', 'rawId']) {
    if (response[field] !== undefined && !(isString(response[field]) && CREDENTIAL_ID.test(response[field]))) {
      throw invalidArgument(`${caller}: response.${field} must be a base64url credential id of at most 1,023 bytes`);
    }
  }
  // `id` is the base64url of `rawId`; reject a client that disagrees with
  // itself (matches SimpleWebAuthn). Only when both are present.
  if (isString(response.id) && isString(response.rawId) && response.id !== response.rawId) {
    throw invalidArgument(`${caller}: response.id must equal response.rawId (base64url mismatch)`);
  }
}

const CEREMONY_FLAGS = [
  'requireUserVerification',
  'requireBackupEligible',
  'requireBackedUp',
  'allowCrossOriginCeremony',
  'allowAnyTopOrigin',
];

/**
 * @param {unknown} value
 * @returns {boolean} a non-empty string, or a non-empty array of non-empty strings
 */
function isStringOrList(value) {
  if (isArray(value)) {
    return value.length > 0 && value.every(entry => isString(entry) && entry.length > 0);
  }
  return isString(value) && value.length > 0;
}

/**
 * Refuse an option the ceremony does not take. A misspelt or invented option
 * used to be ignored, so the setting it meant never applied (a relaxation as
 * much as a tightening) and nothing said so.
 *
 * @param {Record<string, unknown>} params
 * @param {ReadonlySet<string>} known
 * @param {string} caller
 */
export function assertKnownOptions(params, known, caller) {
  for (const key of Object.keys(params)) {
    if (!known.has(key)) {
      throw invalidArgument(
        `${caller}: unknown option ${JSON.stringify(key)}; known options: ${[...known].join(', ')}`,
      );
    }
  }
}

/**
 * Server configuration every `finish` needs, checked before anything is
 * decoded or the single-use challenge is consumed. A policy flag that is not
 * a boolean (a `"false"` from an environment variable, a `null` from JSON
 * config) is refused rather than read by truthiness, which would turn a check
 * off; a configuration error found after the challenge was spent would turn
 * every retry into `CHALLENGE_ALREADY_USED`.
 *
 * @param {Record<string, unknown>} params  the `finish` options
 * @param {string} caller
 * @param {readonly string[]} [extraFlags]  boolean options only this ceremony takes
 */
export function assertCeremonyConfig(params, caller, extraFlags = []) {
  const { challengeToken, expectedRpId, expectedOrigin, expectedTopOrigin } = params;
  if (!isString(challengeToken) || challengeToken.length === 0) {
    throw invalidArgument(`${caller}: challengeToken is required`);
  }
  if (!expectedRpId) {
    throw invalidArgument(`${caller}: expectedRpId is required`);
  }
  if (!isStringOrList(expectedRpId)) {
    throw invalidArgument(`${caller}: expectedRpId must be a non-empty string or a non-empty array of them`);
  }
  if (!expectedOrigin) {
    throw invalidArgument(`${caller}: expectedOrigin is required`);
  }
  if (!(expectedOrigin instanceof RegExp) && !isStringOrList(expectedOrigin)) {
    throw invalidArgument(`${caller}: expectedOrigin must be a non-empty string, a non-empty string array or a RegExp`);
  }
  if (expectedTopOrigin !== undefined && !isStringOrList(expectedTopOrigin)) {
    throw invalidArgument(`${caller}: expectedTopOrigin must be a non-empty string or a non-empty array of them`);
  }
  for (const flag of [...CEREMONY_FLAGS, ...extraFlags]) {
    if (params[flag] !== undefined && !isBoolean(params[flag])) {
      throw invalidArgument(`${caller}: ${flag} must be a boolean`);
    }
  }
}

/**
 * @param {unknown} value
 * @returns {boolean} a positive integer a byte or entry limit can be
 */
export function isPositiveLimit(value) {
  return isInteger(value) && value > 0;
}

/**
 * Parse `clientDataJSON` and check type, origin and embedding policy. The
 * challenge itself is checked by the caller, which consumes it.
 *
 * @param {object} params
 * @param {Uint8Array} params.clientDataJSON
 * @param {'webauthn.create' | 'webauthn.get'} params.expectedType
 * @param {string | string[] | RegExp} params.expectedOrigin
 * @param {boolean} params.allowCrossOriginCeremony
 * @param {string | string[]} [params.expectedTopOrigin]
 * @param {boolean} params.allowAnyTopOrigin
 * @param {string} caller
 * @returns {import('../webauthn/client-data.js').ParsedClientData}
 */
export function verifyClientData(params, caller) {
  const { clientDataJSON, expectedType, expectedOrigin, allowCrossOriginCeremony } = params;
  let clientData;
  try {
    clientData = parseClientData(clientDataJSON);
  } catch (err) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, `${caller}: ${/** @type {Error} */ (err).message}`, {
      cause: err,
    });
  }
  if (clientData.type !== expectedType) {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      `${caller}: clientData.type must be "${expectedType}" (got "${clientData.type}")`,
    );
  }
  if (!matchesOrigin(clientData.origin, expectedOrigin)) {
    throw new PasskeyError(ErrorCode.ORIGIN_MISMATCH, `${caller}: origin "${clientData.origin}" not in expectedOrigin`);
  }
  if (clientData.crossOrigin && !allowCrossOriginCeremony) {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      `${caller}: clientDataJSON.crossOrigin=true — set allowCrossOriginCeremony to accept cross-origin ceremonies`,
    );
  }
  const { expectedTopOrigin, allowAnyTopOrigin } = params;
  assertTopOrigin(clientData, { expectedTopOrigin, allowAnyTopOrigin }, caller);
  return clientData;
}

/**
 * RP ID hash and flag policy on parsed authenticator data.
 *
 * @param {import('../webauthn/auth-data.js').ParsedAuthData} authData
 * @param {string | string[]} expectedRpId
 * @param {{ requireUserPresence?: boolean, requireUserVerification: boolean, requireBackupEligible: boolean, requireBackedUp: boolean }} policy
 * @param {string} caller
 * @returns {string} the RP ID that matched
 */
export function verifyRpAndFlags(authData, expectedRpId, policy, caller) {
  const match = matchRpId(authData.rpIdHash, expectedRpId);
  if (!match) {
    throw new PasskeyError(ErrorCode.RP_ID_MISMATCH, `${caller}: rpIdHash does not match any expected RP ID`);
  }
  // enforceFlags throws the specific code (USER_VERIFICATION_REQUIRED, …).
  enforceFlags(authData.flags, policy);
  return match.matched;
}

/**
 * The part of the result both ceremonies return.
 *
 * @param {object} params
 * @param {import('../webauthn/auth-data.js').ParsedAuthData} params.authData
 * @param {import('../webauthn/client-data.js').ParsedClientData} params.clientData
 * @param {unknown} params.clientExtensionResults
 * @param {unknown} [params.authenticatorAttachment]  as the client reported it
 * @param {string} params.rpId
 */
export function ceremonyResult({ authData, clientData, clientExtensionResults, authenticatorAttachment, rpId }) {
  return {
    // Signed flags: lets an app that relaxed requireUserVerification make its
    // own step-up decision.
    userPresent: authData.flags.up,
    userVerified: authData.flags.uv,
    // Unsigned; only the two values WebAuthn defines are passed on.
    authenticatorAttachment: ATTACHMENTS.has(/** @type {string} */ (authenticatorAttachment))
      ? /** @type {'platform' | 'cross-platform'} */ (authenticatorAttachment)
      : undefined,
    deviceType: deviceTypeFromFlags(authData.flags),
    backedUp: authData.flags.bs,
    extensionResults: {
      client: readClientExtensionResults(/** @type {Record<string, any>} */ (clientExtensionResults)),
      authenticator: readAuthenticatorExtensions(authData.extensions),
    },
    clientData: { origin: clientData.origin, crossOrigin: clientData.crossOrigin, topOrigin: clientData.topOrigin },
    rpId,
  };
}

/**
 * Checks on the `begin` parameters both ceremonies take.
 *
 * @param {{ challengeSecret?: unknown, challengeStore?: any }} params
 * @param {string} caller
 */
export function assertChallengeConfig({ challengeSecret, challengeStore }, caller) {
  if (!challengeSecret) {
    throw invalidArgument(`${caller}: challengeSecret is required`);
  }
  if (!challengeStore || !isFunction(challengeStore.incr)) {
    throw invalidArgument(`${caller}: challengeStore (an IncrStore) is required`);
  }
}

/**
 * @param {unknown} hints
 * @param {string} caller
 */
export function assertHints(hints, caller) {
  if (hints === undefined) {
    return;
  }
  if (!isArray(hints)) {
    throw invalidArgument(`${caller}: hints must be an array`);
  }
  for (const hint of hints) {
    if (!HINT_VALUES.has(hint)) {
      throw invalidArgument(`${caller}: hint "${hint}" is not one of security-key | client-device | hybrid`);
    }
  }
}

/**
 * @param {unknown} timeoutMs
 * @param {string} caller
 * @returns {number}
 */
export function resolveTimeout(timeoutMs, caller) {
  const timeout = timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!isInteger(timeout) || timeout <= 0) {
    throw invalidArgument(`${caller}: timeoutMs must be a positive integer`);
  }
  return /** @type {number} */ (timeout);
}

const DESCRIPTOR_ID = /^[A-Za-z0-9_-]+$/;

/**
 * `excludeCredentials` / `allowCredentials` as the caller passes them: the
 * entries go to the browser as they are.
 *
 * @param {unknown} list
 * @param {'excludeCredentials' | 'allowCredentials'} name
 * @param {string} caller
 */
export function assertCredentialDescriptors(list, name, caller) {
  if (list === undefined) {
    return;
  }
  if (!isArray(list)) {
    throw invalidArgument(`${caller}: ${name} must be an array`);
  }
  list.forEach((c, i) => {
    const at = `${caller}: ${name}[${i}]`;
    if (!isObject(c)) {
      throw invalidArgument(`${at} must be an object`);
    }
    const ok = isUint8Array(c.id) ? c.id.byteLength > 0 : isString(c.id) && DESCRIPTOR_ID.test(c.id);
    if (!ok) {
      throw invalidArgument(`${at}.id must be non-empty bytes or a base64url string`);
    }
    if (c.type !== undefined && c.type !== 'public-key') {
      throw invalidArgument(`${at}.type must be 'public-key'`);
    }
    if (c.transports !== undefined && !(isArray(c.transports) && c.transports.every(isString))) {
      throw invalidArgument(`${at}.transports must be an array of strings`);
    }
  });
}

/**
 * `excludeCredentials` / `allowCredentials` as the options JSON wants them.
 *
 * @param {Array<{ id: string | Uint8Array, type?: string, transports?: string[] }>} [list]
 */
export function toCredentialDescriptors(list = []) {
  return list.map(c => ({
    type: c.type ?? 'public-key',
    id: c.id instanceof Uint8Array ? base64url.encode(c.id) : c.id,
    transports: c.transports,
  }));
}
