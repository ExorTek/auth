import crypto from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';
import {
  assertBytes,
  assertBytesOrString,
  assertObject,
  assertString,
  invalidArgument,
  unsupportedAlgorithm,
} from '../internal/guards.js';

import { assertKeyObject } from '../internal/key-object.js';
import { toBuffer } from '../internal/bytes.js';
import { decodeToken } from '../internal/strict-decode.js';
import { SYMMETRIC, SYMMETRIC_ALGOS } from './algorithms.js';
import { lookupOwn } from '@exortek/shared/lookup-own';

/**
 * @typedef {import('node:crypto').KeyObject} KeyObject
 * @typedef {import('./algorithms.js').SymmetricAlgorithm} SymmetricAlgorithm
 */

/**
 * @typedef {object} EncryptResult
 * @property {Buffer} ciphertext
 * @property {Buffer} iv
 * @property {Buffer} tag  AEAD tag, or the HMAC-SHA256 tag for aes-256-cbc.
 */

/**
 * @typedef {object} SymmetricOptions
 * @property {SymmetricAlgorithm} [algo='aes-256-gcm']
 * @property {string | Buffer | Uint8Array} [aad]  Additional authenticated data (AEAD modes only).
 */

// CBC ENCRYPT-THEN-MAC
//
// Bare CBC is malleable (flip an IV bit, flip the same plaintext bit) and its
// padding check is an oracle. aes-256-cbc therefore authenticates
// `algo || 0 || iv || ciphertext` with HMAC-SHA256 under a key derived
// separately from the encryption key, and the tag is checked before the
// cipher ever sees the data.

/** @param {KeyObject} key */
function cbcKeys(key) {
  const ikm = key.export();
  const derive = (/** @type {string} */ info) => Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), info, 32));
  return { encKey: derive('exortek-cbc-enc'), macKey: derive('exortek-cbc-mac') };
}

/**
 * @param {Buffer} macKey
 * @param {string} algo
 * @param {Buffer} iv
 * @param {Buffer} ciphertext
 */
function cbcTag(macKey, algo, iv, ciphertext) {
  return crypto
    .createHmac('sha256', macKey)
    .update(Buffer.concat([Buffer.from(`${algo}\0`), iv, ciphertext]))
    .digest();
}

/**
 * AAD is only bound by an AEAD mode. CBC-HMAC authenticates iv and
 * ciphertext but has no AAD input, so an `aad` there would be silently
 * ignored — the caller would believe the ciphertext is tied to a context
 * it is not tied to.
 *
 * @param {{ algo: string, spec: { mode: string } }} spec
 */
function assertAadSupported(spec) {
  if (spec.spec.mode !== 'aead') {
    throw invalidArgument(`options.aad is only supported by AEAD algorithms; ${spec.algo} cannot authenticate it`);
  }
}

/**
 * Encrypt `data` with a symmetric key.
 *
 * Generates a fresh random IV per call, so encrypting the same plaintext
 * twice produces different ciphertexts (semantic security). For AEAD
 * modes (`aes-256-gcm`, `chacha20-poly1305`) the authentication tag is
 * returned alongside the ciphertext and must be supplied to
 * {@link decryptSymmetric}.
 *
 * Bind the ciphertext to non-secret context (user id, transaction id,
 * request id, …) by passing `options.aad`; anyone flipping that context
 * during transit will make decryption fail.
 *
 * @param {string | Buffer | Uint8Array} data
 * @param {KeyObject}         key
 * @param {SymmetricOptions}  [options]
 * @returns {EncryptResult}
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` for bad inputs,
 *                         `INVALID_KEY` for non-secret keys, or
 *                         `UNSUPPORTED_ALGORITHM` for unknown `options.algo`.
 *
 * @example
 * const key = await generateKey()
 * const { ciphertext, iv, tag } = encryptSymmetric('hello', key)
 *
 * @example
 * // AAD binds ciphertext to context — tag verifies both together.
 * encryptSymmetric(payload, key, { aad: `user:${userId}` })
 */
export function encryptSymmetric(data, key, options) {
  assertBytesOrString(data, 'data');
  assertKeyObject(key, 'secret', 'symmetric key');
  const spec = _resolveSymmetric(options);
  assertKeyLength(key, spec);
  if (options?.aad !== undefined) {
    assertBytesOrString(options.aad, 'options.aad');
    assertAadSupported(spec);
  }

  const iv = crypto.randomBytes(spec.spec.ivLength);
  if (spec.spec.mode === 'cbc-hmac') {
    const { encKey, macKey } = cbcKeys(key);
    const cbc = crypto.createCipheriv(spec.algo, encKey, iv);
    const ciphertext = Buffer.concat([cbc.update(toBuffer(data, 'data')), cbc.final()]);
    return { ciphertext, iv, tag: cbcTag(macKey, spec.algo, iv, ciphertext) };
  }
  // Only AEAD algorithms reach this point; node types them as CipherGCM.
  const cipher = /** @type {import('node:crypto').CipherGCM} */ (crypto.createCipheriv(spec.algo, key, iv));
  if (options?.aad !== undefined && spec.spec.mode === 'aead') {
    cipher.setAAD(toBuffer(options.aad, 'options.aad'));
  }

  const ciphertext = Buffer.concat([cipher.update(toBuffer(data, 'data')), cipher.final()]);
  const tag = cipher.getAuthTag();

  return { ciphertext, iv, tag };
}

/**
 * The key must be exactly the size the algorithm needs; otherwise node:crypto
 * throws a raw `RangeError` that carries no library code.
 *
 * @param {import('node:crypto').KeyObject} key
 * @param {{ algo: string, spec: { keyLength: number } }} spec
 */
function assertKeyLength(key, spec) {
  if (key.symmetricKeySize !== spec.spec.keyLength) {
    throw new CryptoError(
      ErrorCode.INVALID_KEY,
      `symmetric key must be ${spec.spec.keyLength} bytes for ${spec.algo}; got ${key.symmetricKeySize}`,
    );
  }
}

/**
 * @typedef {object} DecryptOptions
 * @property {SymmetricAlgorithm}          [algo='aes-256-gcm']
 * @property {Buffer | Uint8Array}          iv
 * @property {Buffer | Uint8Array}          [tag]  Required for every algorithm except with `unsafeNoAuth`.
 * @property {string | Buffer | Uint8Array} [aad]  Must match the AAD used during encryption.
 * @property {boolean} [unsafeNoAuth=false]
 *   `aes-256-cbc` only: decrypt raw, unauthenticated CBC (`iv` + ciphertext,
 *   no tag) as produced by releases before the HMAC tag. Malleable and a
 *   padding oracle: use it solely to migrate old data, then re-encrypt.
 *   Never honoured by {@link decryptFromString}.
 */

/**
 * Decrypt a symmetric ciphertext.
 *
 * For AEAD modes (`aes-256-gcm`, `chacha20-poly1305`), integrity is checked
 * BEFORE any plaintext is produced — a bad tag, tampered ciphertext, wrong
 * key or altered AAD all raise `CryptoError(DECRYPT_FAILED)` with no side
 * channel leak. `aes-256-cbc` checks its HMAC tag before touching the
 * padding, so it is not a padding oracle either.
 *
 * @param {Buffer | Uint8Array} ciphertext
 * @param {KeyObject}           key
 * @param {DecryptOptions}      options   `iv` (and `tag` for AEAD) are mandatory.
 * @returns {Buffer}                       Plaintext bytes.
 * @throws {CryptoError}   With code:
 *   - `INVALID_ARGUMENT` if `ciphertext`, `iv` or (AEAD) `tag` are missing / wrong type
 *   - `INVALID_KEY` if `key` is not a secret KeyObject
 *   - `UNSUPPORTED_ALGORITHM` for unknown `options.algo`
 *   - `DECRYPT_FAILED` on any authentication failure
 *
 * @example
 * const plaintext = decryptSymmetric(ciphertext, key, { iv, tag })
 *
 * @example
 * // AAD verification — same AAD as encryption or the tag check fails:
 * decryptSymmetric(ct, key, { iv, tag, aad: `user:${userId}` })
 */
export function decryptSymmetric(ciphertext, key, options) {
  assertBytes(ciphertext, 'ciphertext', {
    hint: 'the raw bytes produced by encryptSymmetric().ciphertext. For a base64url string, use decryptFromString() instead.',
  });
  assertKeyObject(key, 'secret', 'symmetric key');
  assertObject(options, 'options');
  const spec = _resolveSymmetric(options);
  assertKeyLength(key, spec);
  const unsafe = options.unsafeNoAuth === true;
  if (unsafe && spec.algo !== 'aes-256-cbc') {
    throw invalidArgument(`options.unsafeNoAuth only applies to aes-256-cbc; ${spec.algo} is always authenticated`);
  }
  if (!unsafe) {
    assertBytes(options.tag, 'options.tag', {
      hint: `required for ${spec.algo} — pass the tag returned from encryptSymmetric() (${spec.spec.tagLength} bytes)`,
    });
  }
  assertBytes(options.iv, 'options.iv', {
    hint: `pass the iv returned from encryptSymmetric() (${spec.spec.ivLength} bytes for ${spec.algo})`,
  });
  if (options.aad !== undefined) {
    assertBytesOrString(options.aad, 'options.aad');
    assertAadSupported(spec);
  }

  // A short tag is a weaker MAC: GCM happily verifies a 4-byte tag unless
  // the expected length is pinned, giving a forger 2^32 instead of 2^128.
  if (options.iv.length !== spec.spec.ivLength) {
    throw invalidArgument(`options.iv must be ${spec.spec.ivLength} bytes for ${spec.algo}; got ${options.iv.length}`);
  }
  if (!unsafe && /** @type {Uint8Array} */ (options.tag).length !== spec.spec.tagLength) {
    throw new CryptoError(
      ErrorCode.DECRYPT_FAILED,
      `authentication tag must be ${spec.spec.tagLength} bytes for ${spec.algo}; got ${/** @type {Uint8Array} */ (options.tag).length}`,
    );
  }

  if (spec.spec.mode === 'cbc-hmac' && !unsafe) {
    return decryptCbcHmac(ciphertext, key, spec.algo, options.iv, /** @type {Uint8Array} */ (options.tag));
  }

  try {
    const decipher = /** @type {import('node:crypto').DecipherGCM} */ (
      spec.spec.mode === 'aead'
        ? crypto.createDecipheriv(/** @type {import('node:crypto').CipherGCMTypes} */ (spec.algo), key, options.iv, {
            authTagLength: spec.spec.tagLength,
          })
        : crypto.createDecipheriv(spec.algo, key, options.iv)
    );
    if (spec.spec.mode === 'aead') {
      decipher.setAuthTag(/** @type {Uint8Array} */ (options.tag));
      if (options.aad !== undefined) {
        decipher.setAAD(toBuffer(options.aad, 'options.aad'));
      }
    }
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw new CryptoError(
      ErrorCode.DECRYPT_FAILED,
      `authenticated decryption failed — wrong key, tampered ciphertext, wrong iv/tag, or altered AAD. This is an authentication failure, not a bug; treat as unauthorized.`,
      { cause: err },
    );
  }
}

/**
 * Verify the HMAC tag, then decrypt. Every failure — bad tag, wrong key,
 * bad padding — raises the same error so the outcome reveals nothing.
 *
 * @private
 * @param {Buffer | Uint8Array} ciphertext
 * @param {KeyObject} key
 * @param {string} algo
 * @param {Buffer | Uint8Array} iv
 * @param {Buffer | Uint8Array} tag
 */
function decryptCbcHmac(ciphertext, key, algo, iv, tag) {
  const failed = (/** @type {unknown} */ cause = undefined) =>
    new CryptoError(
      ErrorCode.DECRYPT_FAILED,
      `authenticated decryption failed — wrong key, tampered ciphertext, wrong iv/tag, or altered AAD. This is an authentication failure, not a bug; treat as unauthorized.`,
      cause ? { cause } : undefined,
    );
  const { encKey, macKey } = cbcKeys(key);
  const expected = cbcTag(macKey, algo, Buffer.from(iv), Buffer.from(ciphertext));
  if (!crypto.timingSafeEqual(expected, Buffer.from(tag))) {
    throw failed();
  }
  try {
    const decipher = crypto.createDecipheriv(algo, encKey, iv);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw failed(err);
  }
}

/**
 * Encrypt `data` and pack `iv || tag || ciphertext` into a single URL-safe
 * base64url token. The token is fully self-contained: {@link decryptFromString}
 * needs only the key and the token — nothing else must travel alongside.
 *
 * Ideal for session cookies, magic-link tokens, opaque state tokens.
 *
 * @param {string | Buffer | Uint8Array} data
 * @param {KeyObject}                    key
 * @param {SymmetricOptions}             [options]
 * @returns {string}                     base64url(iv || tag || ciphertext)
 * @throws {CryptoError}                 Same codes as {@link encryptSymmetric}.
 *
 * @example
 * const token = encryptToString('user-state', key)
 * res.cookie('session', token, { httpOnly: true, secure: true })
 */
export function encryptToString(data, key, options) {
  const { ciphertext, iv, tag } = encryptSymmetric(data, key, options);
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url');
}

/**
 * Reverse of {@link encryptToString}. Reads `iv || tag || ciphertext` from
 * a base64url token and decrypts.
 *
 * @param {string}           token
 * @param {KeyObject}        key
 * @param {SymmetricOptions} [options]
 * @returns {Buffer}
 * @throws {CryptoError}     With code:
 *   - `INVALID_ARGUMENT` if `token` is not a string
 *   - `INVALID_CIPHERTEXT` if the packed payload is shorter than iv + tag
 *   - Plus every code {@link decryptSymmetric} may raise (DECRYPT_FAILED, …)
 *
 * @example
 * try {
 *   const plaintext = decryptFromString(cookieValue, key)
 * } catch (err) {
 *   if (err.code === ErrorCode.DECRYPT_FAILED) return res.status(401).end()
 *   throw err
 * }
 */
export function decryptFromString(token, key, options) {
  assertString(token, 'token');
  const spec = _resolveSymmetric(options);
  const packed = decodeToken(token, ErrorCode.INVALID_CIPHERTEXT);
  const minLen = spec.spec.ivLength + spec.spec.tagLength;
  if (packed.length < minLen) {
    throw new CryptoError(
      ErrorCode.INVALID_CIPHERTEXT,
      `token is too short to be a valid ${spec.algo} ciphertext — need at least ${minLen} bytes (iv:${spec.spec.ivLength} + tag:${spec.spec.tagLength}), got ${packed.length} after base64url decode`,
    );
  }
  const iv = packed.subarray(0, spec.spec.ivLength);
  const tag = packed.subarray(spec.spec.ivLength, minLen);
  const ciphertext = packed.subarray(minLen);
  // `unsafeNoAuth` is deliberately not forwarded: a token string is always
  // authenticated.
  return decryptSymmetric(ciphertext, key, {
    algo: spec.algo,
    iv,
    tag,
    aad: options?.aad,
  });
}

/**
 * @private
 * @param {SymmetricOptions | DecryptOptions} [options]
 * @returns {{ algo: SymmetricAlgorithm, spec: typeof SYMMETRIC[SymmetricAlgorithm] }}
 */
function _resolveSymmetric(options) {
  const algo = options?.algo ?? 'aes-256-gcm';
  const spec = lookupOwn(SYMMETRIC, algo);
  if (!spec) {
    throw unsupportedAlgorithm(
      `options.algo ${JSON.stringify(algo)} is not a supported symmetric algorithm. Expected one of: ${SYMMETRIC_ALGOS.join(', ')}. Prefer aes-256-gcm or chacha20-poly1305 (both AEAD).`,
    );
  }
  return { algo, spec };
}
