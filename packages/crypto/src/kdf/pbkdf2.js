import crypto from 'node:crypto';
import { promisify } from 'node:util';
import {
  assertBytesOrString,
  assertEncoding,
  invalidArgument,
  assertOptionalObject,
  assertPositiveInt,
  requireSalt,
  unsupportedAlgorithm,
} from '../internal/guards.js';
import { toBuffer } from '../internal/bytes.js';
import { PBKDF2_OWASP_ITERATIONS } from '@exortek/shared/kdf-params';
import { encodeOutput } from '../internal/output.js';
import { SHA2_BYTES, SHA2_DIGESTS, isSha2Digest } from '../internal/digests.js';
import { hashName } from '../internal/hash-name.js';

const pbkdf2Async = promisify(crypto.pbkdf2);

/** Supported PBKDF2 underlying hash functions. */
export const SUPPORTED_PBKDF2_HASHES = SHA2_DIGESTS;

/**
 * @typedef {object} Pbkdf2Options
 * @property {string | Buffer | Uint8Array}      salt                Salt bytes. Should be uniformly
 *                                                                   random and unique per password.
 *                                                                   At least 16 bytes recommended.
 * @property {number}                            [iterations]        Number of PBKDF2 iterations. Defaults
 *                                                                   per digest: 600000 for sha256 / sha384,
 *                                                                   210000 for sha512. Higher = slower + safer.
 * @property {number}                            [keyLength=32]      Output key length in bytes.
 *                                                                   `32` matches AES-256 / HMAC-SHA-256.
 *                                                                   Capped at `255 × hashLength`
 *                                                                   (8160 bytes for sha256). Each
 *                                                                   hashLength block costs another full
 *                                                                   run of `iterations`.
 * @property {'sha256' | 'sha384' | 'sha512'}    [hash='sha512']     Underlying HMAC hash. SHA-512 is
 *                                                                   marginally faster on 64-bit CPUs
 *                                                                   for the same security level.
 * @property {'sha256' | 'sha384' | 'sha512'}    [digest]            Deprecated alias of `hash`.
 * @property {'hex' | 'base64' | 'base64url' | 'buffer'} [encoding='buffer']
 *                                                                   Output format.
 */

/**
 * PBKDF2 (RFC 8018) key derivation from a password / passphrase.
 *
 * Turns a low-entropy secret (a user passphrase) into high-entropy key
 * material suitable for use with symmetric ciphers, HMAC, JWT signing,
 * session-key derivation, or any place a fixed-size Buffer key is
 * required.
 *
 * The output is deterministic under a fixed `(password, salt, iterations,
 * keyLength, hash)` tuple. You must supply the same tuple later to
 * recover the same key — treat all five as part of the "recipe" and
 * store what you need to reproduce it (usually just the salt).
 *
 * **Not a password hash.** For storing password verifiers use
 * `@exortek/password` (Argon2/bcrypt) — PBKDF2 is fine but Argon2 is
 * memory-hard and better resists GPU attacks.
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {Pbkdf2Options}                options
 * @returns {Promise<string | Buffer>}   Encoded key (Buffer by default).
 * @throws {CryptoError}   With code:
 *   - `INVALID_ARGUMENT` if `password` / `salt` types are wrong,
 *     `iterations` / `keyLength` are not positive integers, or `keyLength`
 *     exceeds `255 × hashLength`
 *   - `UNSUPPORTED_ALGORITHM` if `hash` is not one of {@link SUPPORTED_PBKDF2_HASHES}
 *
 * @example
 * // Derive a 32-byte AES-256 key from a passphrase:
 * const salt = bytes(16)
 * const key = await pbkdf2('user passphrase', { salt })
 *
 * @example
 * // Explicit tuning for a specific security posture:
 * const key = await pbkdf2('secret', {
 *   salt,
 *   iterations: 600_000,
 *   keyLength: 64,     // HMAC-SHA-512 key size
 *   hash: 'sha512',
 * })
 */
export async function pbkdf2(password, options) {
  assertBytesOrString(password, 'password');
  assertOptionalObject(options, 'options');
  requireSalt(options, "pbkdf2('pw', { salt: random.bytes(16) })");
  assertBytesOrString(options.salt, 'options.salt');
  const hash = hashName(options, 'digest') ?? 'sha512';
  if (!isSha2Digest(hash)) {
    throw unsupportedAlgorithm(
      `options.hash ${JSON.stringify(hash)} is not supported for PBKDF2. Expected one of: ${SUPPORTED_PBKDF2_HASHES.join(', ')}. sha512 is the default.`,
    );
  }
  const iterations =
    options.iterations ?? PBKDF2_OWASP_ITERATIONS[/** @type {keyof typeof PBKDF2_OWASP_ITERATIONS} */ (hash)];
  assertPositiveInt(iterations, 'options.iterations');
  const keyLength = options.keyLength ?? 32;
  assertPositiveInt(keyLength, 'options.keyLength');
  // Every hashLen-sized block of output costs another full run of the
  // iterations, and Node throws a raw RangeError past 2^31 - 1. Use the HKDF
  // bound (255 × hashLen): far above any key size, and a typed error beyond.
  const maxLength = 255 * SHA2_BYTES[/** @type {keyof typeof SHA2_BYTES} */ (hash)];
  if (keyLength > maxLength) {
    throw invalidArgument(
      `options.keyLength ${keyLength} exceeds the maximum of ${maxLength} bytes for PBKDF2-${hash} (255 × ${maxLength / 255}). Derive one key and expand it with hkdf for more key material.`,
    );
  }

  const encoding = options.encoding ?? 'buffer';
  assertEncoding(encoding, 'options.encoding');

  const derived = await pbkdf2Async(
    toBuffer(password, 'password'),
    toBuffer(options.salt, 'options.salt'),
    iterations,
    keyLength,
    hash,
  );
  return encodeOutput(derived, encoding);
}
