import crypto from 'node:crypto';
import { promisify } from 'node:util';
import {
  assertBytesOrString,
  assertEncoding,
  assertOptionalObject,
  assertPositiveInt,
  requireSalt,
  invalidArgument,
} from '../internal/guards.js';
import { toBuffer } from '../internal/bytes.js';
import { isPowerOfTwo, scryptMaxmem } from '@exortek/shared/kdf-params';
import { encodeOutput } from '../internal/output.js';

// `promisify` only types the overload without options.
const scryptAsync =
  /** @type {(password: Buffer | Uint8Array, salt: Buffer | Uint8Array, keylen: number, options: import('node:crypto').ScryptOptions) => Promise<Buffer>} */ (
    /** @type {unknown} */ (promisify(crypto.scrypt))
  );

/**
 * @typedef {object} ScryptOptions
 * @property {string | Buffer | Uint8Array}      salt              Salt bytes. Must be uniformly random
 *                                                                  and unique per password. ≥ 16 bytes recommended.
 * @property {number}                            [keyLength=32]    Output key length in bytes. No upper bound:
 *                                                                  work and memory grow with it, so keep it
 *                                                                  fixed and never take it from user input.
 * @property {number}                            [N=32768]         CPU/memory cost parameter (power of 2).
 *                                                                  The scrypt paper's interactive tuning is 2^14;
 *                                                                  OWASP recommends 2^17 (r=8, p=1).
 * @property {number}                            [r=8]             Block size parameter.
 * @property {number}                            [p=1]             Parallelisation parameter.
 * @property {number}                            [maxmem]          Node maxmem in bytes. Defaults to
 *                                                                  `128 * N * r` + 16 MiB.
 * @property {'hex' | 'base64' | 'base64url' | 'buffer'} [encoding='buffer']
 *                                                                  Output format.
 */

/**
 * scrypt (RFC 7914) memory-hard key derivation from a password / passphrase.
 *
 * Alternative to {@link pbkdf2} when GPU / ASIC resistance matters —
 * scrypt requires memory proportional to `N × r × p × 128 bytes`, forcing
 * attackers to pay for RAM as well as CPU. Slower to compute than PBKDF2
 * at the same wall-clock cost, but harder to accelerate with dedicated
 * hardware.
 *
 * `maxmem` is sized from `N` and `r`; set `options.maxmem` to cap it.
 *
 * **Not a password hash storage format.** For storing password
 * verifiers use `@exortek/password` (Argon2). scrypt is a KDF primitive
 * — the output is raw key material, not a self-describing hash string.
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {ScryptOptions}                options
 * @returns {Promise<string | Buffer>}   Encoded key (Buffer by default).
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` on bad inputs.
 *
 * @example
 * // Derive a 32-byte AES-256 key from a passphrase:
 * const salt = bytes(16)
 * const key = await scrypt('user passphrase', { salt })
 *
 * @example
 * // Stronger parameters for high-value credentials:
 * const key = await scrypt('secret', {
 *   salt,
 *   N: 2 ** 17,          // 128 MiB memory
 *   keyLength: 64,
 * })
 *
 * @see https://www.rfc-editor.org/rfc/rfc7914 — scrypt Password-Based KDF
 */
export async function scrypt(password, options) {
  assertBytesOrString(password, 'password');
  assertOptionalObject(options, 'options');
  requireSalt(options, "scrypt('pw', { salt: random.bytes(16) })");
  assertBytesOrString(options.salt, 'options.salt');

  const keyLength = options.keyLength ?? 32;
  assertPositiveInt(keyLength, 'options.keyLength');
  const N = options.N ?? 32768;
  if (!isPowerOfTwo(N) || N < 2) {
    throw invalidArgument(`options.N must be a power of two ≥ 2; got ${N}`);
  }
  const r = options.r ?? 8;
  assertPositiveInt(r, 'options.r');
  const p = options.p ?? 1;
  assertPositiveInt(p, 'options.p');

  const encoding = options.encoding ?? 'buffer';
  assertEncoding(encoding, 'options.encoding');

  if (options.maxmem !== undefined) {
    assertPositiveInt(options.maxmem, 'options.maxmem');
  }
  const scryptOpts = { N, r, p, maxmem: options.maxmem ?? scryptMaxmem(N, r) };

  let derived;
  try {
    derived = await scryptAsync(
      toBuffer(password, 'password'),
      toBuffer(options.salt, 'options.salt'),
      keyLength,
      scryptOpts,
    );
  } catch (err) {
    // Node throws for out-of-range N/r/p combinations or maxmem exhaustion.
    throw invalidArgument(
      'scrypt derivation failed — the N / r / p combination is out of range or needs more memory than options.maxmem allows',
      { cause: err },
    );
  }
  return encodeOutput(derived, encoding);
}
