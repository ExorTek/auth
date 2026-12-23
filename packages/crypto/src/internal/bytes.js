/**
 * Coerce string / Buffer / Uint8Array into a Buffer. Wraps
 * `@exortek/shared/bytes` so failures surface as
 * `CryptoError(INVALID_ARGUMENT)` via the bound `invalidArgument`.
 */

import * as sb from '@exortek/shared/bytes';
import { isString } from '@exortek/shared/predicates';
import { invalidArgument } from './guards.js';

/**
 * @param {unknown} value
 * @param {string}  name
 * @returns {Buffer}
 */
export function toBuffer(value, name) {
  try {
    return sb.toBuffer(value, name);
  } catch (err) {
    throw invalidArgument(err instanceof Error ? err.message : String(err), { cause: err });
  }
}

/**
 * @param {unknown} value
 * @param {string}  name
 * @param {'hex' | 'base64' | 'base64url'} encoding
 * @returns {Buffer}
 */
export function toBufferWithEncoding(value, name, encoding) {
  try {
    return sb.toBufferWithEncoding(value, name, encoding);
  } catch (err) {
    throw invalidArgument(err instanceof Error ? err.message : String(err), { cause: err });
  }
}

/**
 * Byte length of a key or secret: UTF-8 bytes for a string, `.length` for
 * bytes. Call after `assertBytesOrString`.
 *
 * @param {string | Uint8Array} value
 * @returns {number}
 */
export function byteLength(value) {
  return isString(value) ? Buffer.byteLength(value, 'utf8') : value.length;
}

/**
 * Refuse a zero-length HMAC key: a MAC under an empty key is one anyone can
 * compute. Short keys stay legal (third-party webhook secrets are what they
 * are); only the empty one is a certain misconfiguration.
 *
 * @param {string | Uint8Array} key
 * @param {string} name
 */
export function assertNonEmptyKey(key, name) {
  if (byteLength(key) === 0) {
    throw invalidArgument(
      `${name} must not be empty — a MAC under an empty key can be computed by anyone. Check that the secret is actually loaded (e.g. the environment variable is set).`,
    );
  }
}
