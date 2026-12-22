import crypto from 'node:crypto';
import { assertBytesOrString } from '../internal/guards.js';
import { resolveHashOptions } from '../internal/hash-options.js';

export { SUPPORTED_HASHES } from '../internal/hash-options.js';
import { encodeOutput } from '../internal/output.js';

/**
 * @typedef {import('../internal/hash-options.js').HashAlgorithm} HashAlgorithm
 * @typedef {import('../internal/hash-options.js').HashOptions} HashOptions
 */

/**
 * Compute a cryptographic hash of `data`.
 *
 * Backed by `node:crypto.createHash`. Default is SHA-256; other algorithms
 * are available via `options.hash` for legacy interop.
 *
 * **Security warning:** `md5` and `sha1` are cryptographically broken —
 * DO NOT use them for password hashing, integrity checks over untrusted
 * inputs, or any collision-resistance dependent use. They are included
 * only for legacy compatibility (checking existing MD5/SHA1 fingerprints).
 *
 * @param {string | Buffer | Uint8Array} data
 * @param {HashOptions}                  [options]
 * @returns {string | Buffer}  Encoded digest (hex string by default);
 *                             `encoding: 'buffer'` returns raw digest bytes.
 * @throws {CryptoError} With code `INVALID_ARGUMENT` if `data` is neither a string nor
 *                       a Buffer, or `UNSUPPORTED_ALGORITHM` if `options.hash` is not
 *                       in {@link SUPPORTED_HASHES}.
 *
 * @example
 * hash('hello world')                     // '...sha256 hex...'
 * hash('hello', { hash: 'sha512' })       // '...sha512 hex...'
 * hash('hello', { encoding: 'base64url' })// '...sha256 base64url...'
 * hash('hello', { encoding: 'buffer' })   // Buffer<...>
 */
export function hash(data, options) {
  assertBytesOrString(data, 'data');
  const { hash: digest, encoding } = resolveHashOptions(options);
  return encodeOutput(crypto.createHash(digest).update(data).digest(), encoding);
}
