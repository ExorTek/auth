/**
 * Shared payload / footer (de)serialisation for the high-level v4.local
 * and v4.public APIs. Keeps JSON + claim handling in one place so
 * `local.js` and `public.js` only wire the crypto.
 */

import { isString, isObject, isBytes } from '@exortek/shared/predicates';

import { applyClaims, validateClaims } from './claims.js';
import { invalidArgument } from './guards.js';
import { PasetoError, ErrorCode } from './errors.js';
import { parseMaybeJson } from './token.js';

/**
 * Coerce `undefined | string | bytes` to a Buffer.
 *
 * @param {unknown} value
 * @param {string} name
 * @returns {Buffer}
 */
export function toBuffer(value, name) {
  if (value === undefined || value === null) {
    return Buffer.alloc(0);
  }
  if (isString(value)) {
    return Buffer.from(value, 'utf8');
  }
  if (isBytes(value)) {
    return Buffer.from(value);
  }
  throw invalidArgument(`${name} must be a string or byte buffer`);
}

/**
 * Serialise the payload into message bytes. Objects get the registered
 * claims applied and are JSON-encoded; strings and byte buffers pass
 * through untouched (no claims).
 *
 * @param {Record<string, unknown> | string | Uint8Array} payload
 * @param {import('../local.js').EncryptOptions} options   claim options (expiresIn, issuer, …)
 * @returns {Buffer}
 */
export function serializePayload(payload, options) {
  if (isBytes(payload)) {
    return toBuffer(payload, 'payload');
  }
  if (isObject(payload)) {
    return Buffer.from(JSON.stringify(applyClaims(payload, options)), 'utf8');
  }
  if (isString(payload) || isBytes(payload)) {
    return toBuffer(payload, 'payload');
  }
  throw invalidArgument('payload must be an object, string, or byte buffer');
}

/**
 * Serialise the footer (object → JSON, string/bytes pass through).
 *
 * @param {unknown} footer
 * @returns {Buffer}
 */
export function serializeFooter(footer) {
  if (!isBytes(footer) && isObject(footer)) {
    return Buffer.from(JSON.stringify(footer), 'utf8');
  }
  return toBuffer(footer, 'footer');
}

/**
 * Turn decrypted/verified message bytes back into the caller's result:
 * parse JSON when it is an object, validate registered claims, and
 * optionally return the `{ payload, footer }` envelope. With
 * `options.raw: true` the payload and footer come back as the exact
 * `Buffer`s (a binary payload is not valid UTF-8 text); a claims payload
 * is still validated.
 *
 * @param {Buffer} message
 * @param {Buffer} footer
 * @param {import('../local.js').DecryptOptions} options
 * @param {string} purpose   'local' | 'public'
 */
export function finalize(message, footer, options, purpose) {
  const text = message.toString('utf8');

  const payload = parseMaybeJson(text);

  if (isObject(payload)) {
    validateClaims(payload, options);
  } else if (
    options.issuer !== undefined ||
    options.subject !== undefined ||
    options.audience !== undefined ||
    options.requireExp === true ||
    options.maxAge !== undefined
  ) {
    // A string / bytes / array payload has no claims to check. Silently
    // passing would let any such token satisfy an issuer / audience / exp /
    // iat requirement the caller asked for.
    throw new PasetoError(ErrorCode.CLAIM_MISMATCH, 'claims were required but the payload is not a claims object');
  }

  const raw = options.raw === true;
  const result = raw ? message : payload;
  if (options.complete === true) {
    return { payload: result, footer: raw ? footer : footer.toString('utf8'), version: 'v4', purpose };
  }
  return result;
}
