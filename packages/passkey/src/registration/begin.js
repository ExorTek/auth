/**
 * `registration.begin` — build a `PublicKeyCredentialCreationOptionsJSON`
 * for the browser to hand to `navigator.credentials.create()`.
 *
 * Returns two things:
 *   - `options`         the JSON dict the RP serves to the client
 *   - `challengeToken`  a signed challenge token the RP must give
 *                       back to `registration.finish` (put it in a
 *                       cookie / server-side session; it carries a
 *                       one-shot binding to userId + method='passkey'
 *                       + step='register')
 */

import * as base64url from '../internal/base64url.js';
import { issuePasskeyChallenge } from '../internal/challenge.js';
import { buildRegistrationExtensions } from '../webauthn/extensions.js';
import { ALGORITHMS, DEFAULT_SUPPORTED_ALGORITHMS } from '../cose/key.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import {
  isString,
  isNonEmptyString,
  isFunction,
  isArray,
  isObject,
  isBoolean,
  isInteger,
  isUint8Array,
} from '@exortek/shared/predicates';

const HINT_VALUES = new Set(['security-key', 'client-device', 'hybrid']);
// 'indirect' is deliberately absent: it has no meaning to a server that
// verifies the statement itself, and browsers treat it like 'direct'.
const ATTESTATION_VALUES = new Set(['none', 'direct', 'enterprise']);
const ATTACHMENT_VALUES = new Set(['platform', 'cross-platform']);
const RESIDENT_KEY_VALUES = new Set(['discouraged', 'preferred', 'required']);
const UV_VALUES = new Set(['required', 'preferred', 'discouraged']);
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** @param {string} message */
function invalid(message) {
  return new PasskeyError(ErrorCode.INVALID_ARGUMENT, `registration.begin: ${message}`);
}

/**
 * @param {unknown} value
 * @param {Set<string>} allowed
 * @param {string} name
 */
function assertOneOf(value, allowed, name) {
  if (value !== undefined && !allowed.has(/** @type {string} */ (value))) {
    throw invalid(`${name} must be one of ${[...allowed].join(' | ')}`);
  }
}

/** @param {unknown} selection */
function checkAuthenticatorSelection(selection) {
  if (selection === undefined) {
    return;
  }
  if (!isObject(selection)) {
    throw invalid('authenticatorSelection must be an object');
  }
  assertOneOf(selection.authenticatorAttachment, ATTACHMENT_VALUES, 'authenticatorSelection.authenticatorAttachment');
  assertOneOf(selection.residentKey, RESIDENT_KEY_VALUES, 'authenticatorSelection.residentKey');
  assertOneOf(selection.userVerification, UV_VALUES, 'authenticatorSelection.userVerification');
  if (selection.requireResidentKey !== undefined && !isBoolean(selection.requireResidentKey)) {
    throw invalid('authenticatorSelection.requireResidentKey must be a boolean');
  }
}

/** @param {unknown} list */
function checkExcludeCredentials(list) {
  if (list === undefined) {
    return;
  }
  if (!isArray(list)) {
    throw invalid('excludeCredentials must be an array');
  }
  list.forEach((c, i) => {
    const at = `excludeCredentials[${i}]`;
    if (!isObject(c)) {
      throw invalid(`${at} must be an object`);
    }
    const ok = isUint8Array(c.id) ? c.id.byteLength > 0 : isNonEmptyString(c.id) && BASE64URL.test(c.id);
    if (!ok) {
      throw invalid(`${at}.id must be non-empty bytes or a base64url string`);
    }
    if (c.type !== undefined && c.type !== 'public-key') {
      throw invalid(`${at}.type must be 'public-key'`);
    }
    if (c.transports !== undefined && !(isArray(c.transports) && c.transports.every(isString))) {
      throw invalid(`${at}.transports must be an array of strings`);
    }
  });
}

/**
 * @param {object} params
 * @param {{ id: string, name: string }} params.rp
 * @param {{ id: string, name: string, displayName: string }} params.user
 * @param {string | Buffer} params.challengeSecret
 * @param {import('@exortek/challenge').IncrStore} params.challengeStore
 * @param {object} [params.authenticatorSelection]
 * @param {'none' | 'direct' | 'enterprise'} [params.attestation='none']
 * @param {Array<'security-key' | 'client-device' | 'hybrid'>} [params.hints]
 * @param {number} [params.timeoutMs=60_000]
 * @param {Array<{ id: string | Uint8Array, type?: string, transports?: string[] }>} [params.excludeCredentials]
 * @param {object} [params.extensions]
 * @param {number[]} [params.supportedAlgorithms]
 * @param {string | number} [params.challengeExpiresIn='5m']
 * @param {string} [params.challengePrefix]
 * @returns {Promise<{
 *   options: Record<string, unknown>,
 *   challengeToken: string,
 * }>}
 */
export async function begin(params) {
  if (!isObject(params)) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'registration.begin: options object required');
  }
  const rp = params.rp;
  const user = params.user;
  if (!rp || !isString(rp.id) || !isString(rp.name)) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'registration.begin: rp.id and rp.name are required strings');
  }
  if (!user || !isNonEmptyString(user.id) || !isString(user.name) || !isString(user.displayName)) {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      'registration.begin: user.id is a required non-empty string; user.name / .displayName are required strings',
    );
  }
  if (!params.challengeSecret) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'registration.begin: challengeSecret is required');
  }
  if (!params.challengeStore || !isFunction(params.challengeStore.incr)) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'registration.begin: challengeStore (an IncrStore) is required');
  }

  const attestation = params.attestation ?? 'none';
  if (!ATTESTATION_VALUES.has(attestation)) {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      `registration.begin: attestation must be 'none' | 'direct' | 'enterprise' (got "${attestation}")`,
    );
  }

  const hints = params.hints;
  if (hints !== undefined) {
    if (!isArray(hints)) {
      throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'registration.begin: hints must be an array');
    }
    for (const h of hints) {
      if (!HINT_VALUES.has(h)) {
        throw new PasskeyError(
          ErrorCode.INVALID_ARGUMENT,
          `registration.begin: hint "${h}" is not one of security-key | client-device | hybrid`,
        );
      }
    }
  }

  const timeout = params.timeoutMs ?? 60_000;
  if (!isInteger(timeout) || timeout <= 0) {
    throw invalid('timeoutMs must be a positive integer');
  }
  checkAuthenticatorSelection(params.authenticatorSelection);
  checkExcludeCredentials(params.excludeCredentials);
  const supported = params.supportedAlgorithms;
  if (
    supported !== undefined &&
    !(isArray(supported) && supported.length > 0 && supported.every(a => isInteger(a) && String(a) in ALGORITHMS))
  ) {
    throw invalid(
      `supportedAlgorithms must be a non-empty array of supported COSE algorithm ids (${Object.keys(ALGORITHMS).join(', ')})`,
    );
  }
  const algorithms = [...new Set(supported ?? DEFAULT_SUPPORTED_ALGORITHMS)];
  const extensions = buildRegistrationExtensions(params.extensions ?? {});

  const { challengeToken, challengeBase64Url } = await issuePasskeyChallenge({
    secret: params.challengeSecret,
    store: params.challengeStore,
    step: 'register',
    userId: user.id,
    expiresIn: params.challengeExpiresIn ?? '5m',
    prefix: params.challengePrefix,
  });

  const options = {
    rp: { id: rp.id, name: rp.name },
    user: {
      // WebAuthn expects user.id as an ArrayBuffer serialised to
      // base64url. We take a string in, base64url-encode its UTF-8
      // bytes so it round-trips predictably back at finish time.
      id: base64url.encode(new TextEncoder().encode(user.id)),
      name: user.name,
      displayName: user.displayName,
    },
    challenge: challengeBase64Url,
    pubKeyCredParams: algorithms.map(alg => ({ type: 'public-key', alg })),
    timeout,
    attestation,
    authenticatorSelection: params.authenticatorSelection,
    excludeCredentials: (params.excludeCredentials ?? []).map(c => ({
      type: c.type ?? 'public-key',
      id: c.id instanceof Uint8Array ? base64url.encode(c.id) : c.id,
      transports: c.transports,
    })),
  };
  if (hints !== undefined) {
    options.hints = [...new Set(hints)];
  }
  if (Object.keys(extensions).length > 0) {
    options.extensions = extensions;
  }

  return { options, challengeToken };
}
