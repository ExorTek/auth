import crypto from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';

/** @typedef {import('node:crypto').KeyObject} KeyObject */

// CBC ENCRYPT-THEN-MAC
//
// Bare CBC is malleable (flip an IV bit, flip the same plaintext bit) and its
// padding check is an oracle. aes-256-cbc therefore authenticates
// `algo || 0 || iv || ciphertext` with HMAC-SHA256 under a key derived
// separately from the encryption key, and the tag is checked before the
// cipher ever sees the data.

// The split costs a key export and two HKDF runs. A KeyObject is immutable,
// so the result is cached per key object and goes when the key does.
/** @type {WeakMap<KeyObject, { encKey: Buffer, macKey: Buffer }>} */
const _subKeys = new WeakMap();

/** @param {KeyObject} key */
export function cbcKeys(key) {
  const hit = _subKeys.get(key);
  if (hit) {
    return hit;
  }
  const ikm = key.export();
  const derive = (/** @type {string} */ info) => Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), info, 32));
  const keys = Object.freeze({ encKey: derive('exortek-cbc-enc'), macKey: derive('exortek-cbc-mac') });
  _subKeys.set(key, keys);
  return keys;
}

/**
 * @param {Buffer} macKey
 * @param {string} algo
 * @param {Buffer} iv
 * @param {Buffer} ciphertext
 */
export function cbcTag(macKey, algo, iv, ciphertext) {
  return crypto
    .createHmac('sha256', macKey)
    .update(Buffer.concat([Buffer.from(`${algo}\0`), iv, ciphertext]))
    .digest();
}

/**
 * Verify the HMAC tag, then decrypt. Every failure — bad tag, wrong key,
 * bad padding — raises the same error so the outcome reveals nothing.
 *
 * @param {Buffer | Uint8Array} ciphertext
 * @param {KeyObject} key
 * @param {string} algo
 * @param {Buffer | Uint8Array} iv
 * @param {Buffer | Uint8Array} tag
 */
export function decryptCbcHmac(ciphertext, key, algo, iv, tag) {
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
