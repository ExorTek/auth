import { isArray, isBuffer, isObject, isString } from '@exortek/shared/predicates';
import { assertNoReservedHeaders } from './crit.js';
import { JwsError, ErrorCode } from './errors.js';

/**
 * Build the protected header a signer starts from: `alg`, caller extras
 * (reserved names refused), then `kid`, so the top-level option wins over
 * `options.header.kid`, and a copy of `crit`.
 *
 * @param {string} alg
 * @param {{ kid?: string, header?: Record<string, unknown>, crit?: unknown }} options
 * @param {string} fnName  Calling function, for the message prefix
 * @returns {Record<string, unknown>}
 */
export function buildProtectedHeader(alg, options, fnName) {
  /** @type {Record<string, unknown>} */
  const header = { alg };
  if (isObject(options.header)) {
    assertNoReservedHeaders(options.header, fnName);
    for (const [k, v] of Object.entries(options.header)) {
      header[k] = v;
    }
  }
  if (options.kid !== undefined) {
    if (!isString(options.kid)) {
      throw new JwsError(ErrorCode.INVALID_HEADER, `${fnName}: \`kid\` must be a string when set`);
    }
    header.kid = options.kid;
  }
  if (options.crit !== undefined) {
    header.crit = isArray(options.crit) ? [...options.crit] : options.crit;
  }
  return header;
}

/**
 * Convert an arbitrary payload into raw bytes ready for signing.
 * Buffers / Uint8Arrays pass through; strings are UTF-8; everything else
 * goes through `JSON.stringify`.
 *
 * @param {unknown} payload
 * @returns {Buffer}
 */
export function payloadBytes(payload) {
  if (isBuffer(payload)) {
    return payload;
  }
  if (payload instanceof Uint8Array) {
    return Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength);
  }
  if (isString(payload)) {
    return Buffer.from(payload, 'utf8');
  }
  return Buffer.from(JSON.stringify(payload), 'utf8');
}
