/**
 * Shared-secret input handling for the HMAC-signed token packages.
 *
 * `challenge`, `magic-link` and `session` all take a server secret as a
 * string or bytes, refuse anything under {@link MIN_SECRET_BYTES}, and
 * hand a `Buffer` to `createHmac`. This module is the one copy of that
 * rule. Like the guards in `./asserts`, the coercer is built by a
 * factory so each package throws its own error class and code.
 */

import { isBuffer, isBytes, isString } from './predicates.js';

/** Smallest accepted secret, in bytes: 256 bits for HMAC-SHA-256. */
export const MIN_SECRET_BYTES = 32;

/**
 * Byte length of a secret: UTF-8 bytes for a string, element count for bytes.
 *
 * @param {string | Uint8Array} secret
 * @returns {number}
 */
export function secretByteLength(secret) {
  return isString(secret) ? Buffer.byteLength(secret, 'utf8') : secret.length;
}

/**
 * @typedef {object} CoerceSecretErrors
 * @property {(message: string) => Error} tooShort  Error for a secret under {@link MIN_SECRET_BYTES}.
 * @property {(message: string) => Error} wrongType Error for a value that is neither a string nor bytes.
 * @property {string} [hint]                        Appended to the too-short message.
 */

/**
 * Build a coercer that turns a string or byte secret into a `Buffer`
 * of at least {@link MIN_SECRET_BYTES} bytes, or throws.
 *
 * @param {CoerceSecretErrors} errors
 * @returns {(input: unknown, name: string) => Buffer}
 */
export function makeCoerceSecret({ tooShort, wrongType, hint }) {
  const suffix = hint ? `. ${hint}` : '';
  return (input, name) => {
    if (!isString(input) && !isBytes(input)) {
      throw wrongType(`${name} must be a string, Buffer, or Uint8Array`);
    }
    const length = secretByteLength(input);
    if (length < MIN_SECRET_BYTES) {
      throw tooShort(`${name} must be at least ${MIN_SECRET_BYTES} bytes; got ${length}${suffix}`);
    }
    if (isString(input)) {
      return Buffer.from(input, 'utf8');
    }
    return isBuffer(input) ? input : Buffer.from(input);
  };
}
