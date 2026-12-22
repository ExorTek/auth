import { assertEncoding, assertOptionalObject, unsupportedAlgorithm } from './guards.js';
import { hashName } from './hash-name.js';

/**
 * @typedef {'sha256' | 'sha384' | 'sha512'
 *         | 'sha3-256' | 'sha3-384' | 'sha3-512'
 *         | 'blake2b512' | 'blake2s256'
 *         | 'sha1' | 'md5'} HashAlgorithm
 */

/**
 * @typedef {object} HashOptions
 * @property {HashAlgorithm} [hash='sha256']  Digest algorithm. See {@link SUPPORTED_HASHES}.
 * @property {HashAlgorithm} [algo]           Deprecated alias of `hash`.
 * @property {'hex' | 'base64' | 'base64url' | 'buffer'} [encoding='hex']
 *   Output encoding. Use `'hex'` for stored password/token hashes (developer-
 *   friendly, comparable), `'base64url'` for JWT / URL contexts, and
 *   `'buffer'` for raw digest bytes (key derivation, envelope construction,
 *   further chained hashing).
 */

/**
 * Whitelist of supported hash algorithms.
 *
 * Groups:
 * - **SHA-2** (`sha256`, `sha384`, `sha512`) — the modern default.
 * - **SHA-3** (`sha3-256`, `sha3-384`, `sha3-512`) — RFC 6234 / FIPS 202.
 *   Structurally distinct from SHA-2 (Keccak sponge) — pick this if you
 *   want a hedge against future cryptanalytic advances in SHA-2.
 * - **BLAKE2** (`blake2b512`, `blake2s256`) — RFC 7693. Faster than SHA-3
 *   on modern CPUs, comparable security.
 * - **Legacy** (`sha1`, `md5`) — cryptographically broken, included only
 *   for interop with existing digests.
 */
export const SUPPORTED_HASHES = /** @type {const} */ ([
  'sha256',
  'sha384',
  'sha512',
  'sha3-256',
  'sha3-384',
  'sha3-512',
  'blake2b512',
  'blake2s256',
  'sha1',
  'md5',
]);
const _SUPPORTED = new Set(SUPPORTED_HASHES);

/**
 * @param {HashOptions} [options]
 * @returns {{ hash: HashAlgorithm, encoding: 'hex' | 'base64' | 'base64url' | 'buffer' }}
 */
export function resolveHashOptions(options) {
  assertOptionalObject(options, 'options');
  const hash = hashName(options, 'algo') ?? 'sha256';
  if (!_SUPPORTED.has(hash)) {
    throw unsupportedAlgorithm(
      `options.hash ${JSON.stringify(hash)} is not a supported hash. Expected one of: ${SUPPORTED_HASHES.join(', ')}. Prefer sha256 unless you have a reason to use another.`,
    );
  }
  const encoding = options?.encoding ?? 'hex';
  assertEncoding(encoding, 'encoding');
  return { hash, encoding };
}
