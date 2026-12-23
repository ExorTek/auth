import crypto from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';
import {
  assertBytesOrString,
  assertOptionalObject,
  assertString,
  invalidArgument,
  unsupportedAlgorithm,
} from '../internal/guards.js';
import { byteLength, toBuffer } from '../internal/bytes.js';
import { SHA2_DIGESTS, isSha2Digest } from '../internal/digests.js';
import { decodeToken } from '../internal/strict-decode.js';
import { hashName } from '../internal/hash-name.js';
import { GCM_IV_BYTES, GCM_TAG_BYTES, gcmDecrypt, gcmEncrypt } from '../internal/aes-gcm.js';
import { pbkdf2 } from '../kdf/pbkdf2.js';
import { PBKDF2_OWASP_ITERATIONS } from '@exortek/shared/kdf-params';

// Fixed layout for the packed token:
//   [0..15]  salt   (16 bytes)
//   [16..27] iv     (12 bytes — AES-GCM nonce)
//   [28..43] tag    (16 bytes — AES-GCM auth tag)
//   [44..]   ciphertext
const SALT_LENGTH = 16;
const HEADER_LENGTH = SALT_LENGTH + GCM_IV_BYTES + GCM_TAG_BYTES;
const HEX_RE = /^(?:[0-9a-f]{2})*$/;

// KDF defaults — OWASP 2023 for PBKDF2-SHA512.
const DEFAULT_KDF_DIGEST = 'sha512';
// The shared OWASP counts are the floor per digest. New tokens may not be
// minted below them; decryption still honours whatever the caller pins, so
// older low-iteration tokens remain readable.
const MIN_ITERATIONS = PBKDF2_OWASP_ITERATIONS;

/**
 * @typedef {object} PassphraseOptions
 * @property {number}                             [iterations] PBKDF2 iterations. Defaults to the digest's floor (210000 for sha512, 600000 for sha256/sha384). Higher = safer + slower.
 * @property {'sha256' | 'sha384' | 'sha512'}     [hash='sha512']     Underlying PBKDF2 hash.
 * @property {'sha256' | 'sha384' | 'sha512'}     [kdf]                Deprecated alias of `hash`.
 * @property {'hex' | 'base64url'}                [encoding='base64url'] Token output encoding.
 *
 * The `hash` + `iterations` used at encryption MUST be supplied again at
 * decryption — they are not embedded in the token to keep it compact.
 * If you customise them, make sure both sides agree.
 */

/**
 * Password-Based Encryption (PBE, RFC 8018) — encrypt `data` with a key
 * derived from `passphrase` via PBKDF2, sealed with AES-256-GCM.
 *
 * Pipeline:
 *   1. Draw 16 random salt bytes.
 *   2. Derive a 256-bit key with PBKDF2-SHA512 (210,000 iterations by default).
 *   3. Encrypt with AES-256-GCM (fresh 96-bit IV, 128-bit auth tag).
 *   4. Return base64url(salt || iv || tag || ciphertext).
 *
 * The passphrase is NOT stored — you must supply it again for decryption.
 * The salt, IV and tag travel in the token; `hash` and `iterations` do not,
 * so {@link decryptWithPassphrase} needs the same values if you customised
 * them.
 *
 * **Different from `@exortek/password`.** That is one-way user
 * authentication (password hashing). This is two-way data encryption with
 * a passphrase key. Use this for encrypting backup files, config secrets,
 * envelope-encrypted user data — anywhere a human-typed secret unlocks
 * data.
 *
 * @param {string | Buffer | Uint8Array} data       Plaintext.
 * @param {string | Buffer | Uint8Array} passphrase Encryption passphrase.
 * @param {PassphraseOptions}            [options]
 * @returns {Promise<string>}                       Packed token: `salt || iv || tag || ciphertext`.
 * @throws {CryptoError}                            With code `INVALID_ARGUMENT` on bad
 *                                                  inputs (an empty `passphrase` included),
 *                                                  `UNSUPPORTED_ALGORITHM` for an unknown `hash`.
 *
 * @example
 * const token = await encryptWithPassphrase('secret data', 'my-passphrase')
 * // → 'V1StGXR8Z5jdHi6BmyTQ...'  (self-contained, safe to store / transmit)
 *
 * @example
 * // Higher-cost KDF for high-value secrets:
 * const t = await encryptWithPassphrase(data, pw, { iterations: 600_000 })
 *
 * @see https://www.rfc-editor.org/rfc/rfc8018 — PKCS #5 Password-Based Cryptography Spec v2.1
 */
export async function encryptWithPassphrase(data, passphrase, options) {
  assertBytesOrString(data, 'data');
  assertBytesOrString(passphrase, 'passphrase');
  assertOptionalObject(options, 'options');
  if (byteLength(passphrase) === 0) {
    throw invalidArgument('passphrase must not be empty — an empty passphrase protects nothing');
  }

  const hash = hashName(options, 'kdf') ?? DEFAULT_KDF_DIGEST;
  // Check the name before the floor lookup: a non-string or a prototype key
  // ('constructor') would otherwise read through the table.
  if (!isSha2Digest(hash) || !Object.hasOwn(MIN_ITERATIONS, hash)) {
    throw unsupportedAlgorithm(
      `options.hash ${JSON.stringify(hash)} is not supported for passphrase encryption. Expected one of: ${SHA2_DIGESTS.join(', ')}. sha512 is the default.`,
    );
  }
  const floor = MIN_ITERATIONS[/** @type {keyof typeof MIN_ITERATIONS} */ (hash)];
  const iterations = options?.iterations ?? floor;
  if (!Number.isSafeInteger(iterations) || iterations < floor) {
    throw invalidArgument(
      `options.iterations must be an integer ≥ ${floor} for PBKDF2-${hash.toUpperCase()}; got ${iterations}`,
    );
  }
  const encoding = options?.encoding ?? 'base64url';
  if (encoding !== 'hex' && encoding !== 'base64url') {
    throw invalidArgument(`options.encoding must be 'hex' or 'base64url' (URL-safe); got ${JSON.stringify(encoding)}`);
  }

  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = /** @type {Buffer} */ (
    await pbkdf2(passphrase, {
      salt,
      iterations,
      keyLength: 32,
      hash,
      encoding: 'buffer',
    })
  );

  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const { ciphertext, tag } = gcmEncrypt(key, iv, toBuffer(data, 'data'));

  return Buffer.concat([salt, iv, tag, ciphertext]).toString(encoding);
}

/**
 * Reverse of {@link encryptWithPassphrase}. Unpacks the token, re-derives
 * the AES key with PBKDF2 + the embedded salt, and decrypts with
 * AES-256-GCM.
 *
 * The `iterations` and `hash` MUST match what was used at encryption
 * (defaults: SHA-512 with 210,000 iterations; 600,000 for sha256/sha384). If you passed custom values
 * to {@link encryptWithPassphrase}, pass the same here.
 *
 * @param {string}            token
 * @param {string | Buffer | Uint8Array} passphrase
 * @param {PassphraseOptions} [options]
 * @returns {Promise<Buffer>}                       Plaintext bytes.
 * @throws {CryptoError}   With code:
 *   - `INVALID_ARGUMENT` on bad types / encoding
 *   - `INVALID_CIPHERTEXT` if the token is truncated below the fixed header
 *   - `DECRYPT_FAILED` on wrong passphrase, mismatched KDF options, or tampering
 *
 * @example
 * const plaintext = await decryptWithPassphrase(token, 'my-passphrase')
 * console.log(plaintext.toString('utf8'))
 *
 * @example
 * try {
 *   await decryptWithPassphrase(token, wrongPassphrase)
 * } catch (err) {
 *   if (err.code === 'DECRYPT_FAILED') return console.error('wrong passphrase')
 *   throw err
 * }
 */
export async function decryptWithPassphrase(token, passphrase, options) {
  assertString(token, 'token');
  assertBytesOrString(passphrase, 'passphrase');
  assertOptionalObject(options, 'options');

  const hash = hashName(options, 'kdf') ?? DEFAULT_KDF_DIGEST;
  const iterations =
    options?.iterations ?? MIN_ITERATIONS[/** @type {keyof typeof MIN_ITERATIONS} */ (hash)] ?? MIN_ITERATIONS.sha256;
  const encoding = options?.encoding ?? 'base64url';
  if (encoding !== 'hex' && encoding !== 'base64url') {
    throw invalidArgument(`options.encoding must be 'hex' or 'base64url' (URL-safe); got ${JSON.stringify(encoding)}`);
  }

  const packed = decodeForEncoding(token, encoding);
  if (packed.length < HEADER_LENGTH) {
    throw new CryptoError(
      ErrorCode.INVALID_CIPHERTEXT,
      `token is too short to be a valid PBE ciphertext — need at least ${HEADER_LENGTH} bytes for salt (${SALT_LENGTH}) + iv (${GCM_IV_BYTES}) + tag (${GCM_TAG_BYTES}), got ${packed.length} after ${encoding} decode`,
    );
  }

  const salt = packed.subarray(0, SALT_LENGTH);
  const iv = packed.subarray(SALT_LENGTH, SALT_LENGTH + GCM_IV_BYTES);
  const tag = packed.subarray(SALT_LENGTH + GCM_IV_BYTES, HEADER_LENGTH);
  const ciphertext = packed.subarray(HEADER_LENGTH);

  const key = /** @type {Buffer} */ (
    await pbkdf2(passphrase, {
      salt,
      iterations,
      keyLength: 32,
      hash,
      encoding: 'buffer',
    })
  );

  try {
    return gcmDecrypt(key, iv, ciphertext, tag);
  } catch (err) {
    throw new CryptoError(
      ErrorCode.DECRYPT_FAILED,
      `passphrase decryption failed — wrong passphrase, tampered token, or mismatched KDF options (iterations must be ${iterations}, hash must be '${hash}' — the same values used at encryption time)`,
      { cause: err },
    );
  }
}

/**
 * `Buffer.from` skips what it cannot read, which would give one token many
 * spellings.
 *
 * @param {string} token
 * @param {'hex' | 'base64url'} encoding
 * @returns {Buffer}
 */
function decodeForEncoding(token, encoding) {
  if (encoding === 'base64url') {
    return decodeToken(token, ErrorCode.INVALID_CIPHERTEXT);
  }
  if (!HEX_RE.test(token)) {
    throw new CryptoError(ErrorCode.INVALID_CIPHERTEXT, 'token is not lower-case hex');
  }
  return Buffer.from(token, 'hex');
}
