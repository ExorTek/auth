import { isArray, isBuffer, isString } from '@exortek/shared/predicates';
import { makeMergeHeaderBag } from '@exortek/shared/header-bag';
import { JwsError, ErrorCode } from './errors.js';

/**
 * `alg`, `crit` and `b64` have dedicated sign options; accepting them in
 * the free-form `header` bag would let a caller bypass those checks.
 */
const mergeHeaderBag = makeMergeHeaderBag(JwsError, ErrorCode, ['alg', 'crit', 'b64']);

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
  const header = mergeHeaderBag({ alg }, options.header, fnName);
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
  /** @type {string | undefined} */
  let json;
  try {
    json = JSON.stringify(payload);
  } catch (err) {
    // a BigInt, a cycle, or a throwing toJSON
    throw new JwsError(ErrorCode.INVALID_PAYLOAD, 'sign: payload cannot be serialised as JSON', { cause: err });
  }
  if (!isString(json)) {
    throw new JwsError(ErrorCode.INVALID_PAYLOAD, `sign: a ${typeof payload} payload has no JSON form`);
  }
  return Buffer.from(json, 'utf8');
}

/**
 * Run the algorithm's signer. node:crypto refuses some keys only at this
 * point (an `rsa-pss` key under RS256, a PSS key restricted to another
 * digest); its raw error becomes the package's typed INVALID_KEY.
 *
 * @param {{ sign: (key: import('node:crypto').KeyObject, input: Buffer) => Buffer | Promise<Buffer> }} meta
 * @param {import('node:crypto').KeyObject} keyObj
 * @param {Buffer} signingInput
 * @param {string} alg
 * @param {string} fnName
 * @returns {Promise<Buffer>}
 */
export async function signWith(meta, keyObj, signingInput, alg, fnName) {
  try {
    return await meta.sign(keyObj, signingInput);
  } catch (err) {
    throw new JwsError(ErrorCode.INVALID_KEY, `${fnName}: the key cannot sign with ${alg}`, { cause: err });
  }
}
