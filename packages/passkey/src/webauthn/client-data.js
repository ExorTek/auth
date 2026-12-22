/**
 * Parse and sanity-check `clientDataJSON` — the UTF-8 JSON blob the
 * browser hands us alongside every WebAuthn response.
 *
 * Shape (WebAuthn L3 §5.8.1, "CollectedClientData"):
 *
 *   {
 *     type:           "webauthn.create" | "webauthn.get",
 *     challenge:      <base64url of the server-issued challenge>,
 *     origin:         <the RP's origin, e.g. "https://example.com">,
 *     crossOrigin?:   boolean (default false),
 *     topOrigin?:     origin of the top-level page, for cross-origin use,
 *     tokenBinding?:  deprecated; ignored
 *   }
 *
 * Deliberate design: this module ONLY parses. Challenge / origin /
 * RP-ID equality checks live next to the flow-specific policy code
 * (`registration.finish`, `authentication.finish`), where the
 * expected values are known. That keeps the parser reusable for
 * both flows without turning it into a soup of optional params.
 */

import * as base64url from '../internal/base64url.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { isString, isBoolean, isObject } from '@exortek/shared/predicates';

/**
 * @typedef {'webauthn.create' | 'webauthn.get'} ClientDataType
 *
 * @typedef {object} ParsedClientData
 * @property {ClientDataType} type
 * @property {Uint8Array} challenge      base64url-decoded raw challenge
 * @property {string} challengeBase64Url original base64url string
 * @property {string} origin
 * @property {boolean} crossOrigin
 * @property {string} [topOrigin]  origin of the top-level page; only set for cross-origin use
 * @property {Uint8Array} raw             the input bytes, unchanged
 */

const VALID_TYPES = new Set(['webauthn.create', 'webauthn.get']);

/**
 * @param {Uint8Array} bytes  clientDataJSON as received
 * @returns {ParsedClientData}
 */
export function parseClientData(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, 'clientData: expected Uint8Array');
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      `clientData: not valid UTF-8 (${/** @type {Error} */ (err).message})`,
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      `clientData: not valid JSON (${/** @type {Error} */ (err).message})`,
    );
  }
  if (!isObject(parsed)) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, 'clientData: root must be a JSON object');
  }

  const { type, challenge, origin, crossOrigin, topOrigin } = parsed;

  if (!VALID_TYPES.has(type)) {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      `clientData: type "${type}" is not "webauthn.create" or "webauthn.get"`,
    );
  }
  if (!isString(challenge) || challenge.length === 0) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, 'clientData: challenge missing or not a string');
  }
  if (!isString(origin) || origin.length === 0) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, 'clientData: origin missing or not a string');
  }
  if (crossOrigin !== undefined && !isBoolean(crossOrigin)) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, 'clientData: crossOrigin must be a boolean when present');
  }

  if (topOrigin !== undefined && !isString(topOrigin)) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, 'clientData: topOrigin must be a string when present');
  }

  let challengeBytes;
  try {
    challengeBytes = new Uint8Array(base64url.decode(challenge));
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      `clientData: challenge is not valid base64url (${/** @type {Error} */ (err).message})`,
    );
  }
  if (challengeBytes.byteLength === 0) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, 'clientData: challenge decoded to zero bytes');
  }

  return {
    type,
    challenge: challengeBytes,
    challengeBase64Url: challenge,
    origin,
    crossOrigin: crossOrigin === true,
    topOrigin,
    raw: bytes,
  };
}
