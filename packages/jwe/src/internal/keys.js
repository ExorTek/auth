/**
 * Key material normaliser — turn JWK objects, `KeyObject`s, PEM strings,
 * and raw `Buffer` / `Uint8Array` secrets into the concrete shape each
 * key-management family needs: a `Buffer` for the symmetric families
 * (`dir`, AES-KW) and a `KeyObject` for the asymmetric ones (RSA-OAEP,
 * ECDH-ES). Shape mismatches surface as {@link ErrorCode.INVALID_KEY}
 * at the boundary rather than as a cryptic error deep in `node:crypto`.
 */

import { createPublicKey, createPrivateKey, KeyObject } from 'node:crypto';
import { isObject, isBytes, isString } from '@exortek/shared/predicates';
import { createImportCache, jwkFingerprint, weakRsaModulus } from '@exortek/shared/normalize-key';
import { JweError, ErrorCode } from './errors.js';
import { decode as b64uDecode } from './base64url.js';

/**
 * @typedef {import('node:crypto').KeyObject | Buffer | Uint8Array | string | Record<string, unknown>} KeyInput
 */

/**
 * Imported asymmetric keys, so a service handed the same JWK object or PEM
 * string on every request does not re-import it each time (an RSA private
 * import costs about as much as the decryption). JWK objects are keyed by
 * identity, tagged with a fingerprint of their key members so a key
 * rotated in place is re-imported; PEM strings live in a bounded map.
 * Only successful imports are cached.
 */
const imports = createImportCache();

/**
 * Normalise caller-supplied symmetric key material to a `Buffer` of the
 * exact expected length.
 *
 * @param {KeyInput} key
 * @param {number} expectedBytes
 * @param {string} label  Human context for the error message (`alg`).
 * @returns {Buffer}
 */
export function normalizeSymmetric(key, expectedBytes, label) {
  let bytes;
  if (isBytes(key)) {
    bytes = Buffer.from(/** @type {Buffer | Uint8Array} */ (key));
  } else if (key instanceof KeyObject) {
    if (key.type !== 'secret') {
      throw new JweError(ErrorCode.INVALID_KEY, `${label}: expected a secret KeyObject, got a ${key.type} key.`);
    }
    bytes = key.export();
  } else if (isObject(key) && key.kty === 'oct' && isString(key.k)) {
    bytes = b64uDecode(/** @type {string} */ (key.k));
  } else {
    throw new JweError(
      ErrorCode.INVALID_KEY,
      `${label}: expected symmetric key material — a Buffer/Uint8Array, an oct JWK, or a secret KeyObject.`,
    );
  }
  if (bytes.length !== expectedBytes) {
    throw new JweError(
      ErrorCode.INVALID_KEY,
      `${label}: key must be ${expectedBytes} bytes for this algorithm, got ${bytes.length}.`,
    );
  }
  return bytes;
}

/**
 * Normalise caller-supplied key material to a public `KeyObject` (used
 * when encrypting). A private key / JWK is accepted and reduced to its
 * public half.
 *
 * @param {KeyInput} key
 * @returns {KeyObject}
 */
export function normalizePublicKey(key) {
  if (key instanceof KeyObject) {
    if (key.type === 'public') {
      return key;
    }
    if (key.type === 'private') {
      return createPublicKey(key);
    }
    throw new JweError(ErrorCode.INVALID_KEY, 'expected a public or private KeyObject, got a secret key.');
  }
  try {
    if (isObject(key)) {
      const jwk = /** @type {import('node:crypto').JsonWebKey} */ (key);
      // A JWK carrying `d` is private; reduce it to the public key.
      return imports.object(jwk, `pub:${jwkFingerprint(/** @type {Record<string, unknown>} */ (key))}`, () =>
        isString(jwk.d)
          ? createPublicKey(createPrivateKey({ key: jwk, format: 'jwk' }))
          : createPublicKey({ key: jwk, format: 'jwk' }),
      );
    }
    if (isString(key)) {
      // PEM — public directly, or a private PEM reduced to its public half.
      const pem = /** @type {string} */ (key);
      return imports.string(pem, 'pub', () => {
        try {
          return createPublicKey(pem);
        } catch {
          return createPublicKey(createPrivateKey(pem));
        }
      });
    }
  } catch (err) {
    throw new JweError(
      ErrorCode.INVALID_KEY,
      `could not read public key — ${err instanceof Error ? err.message : String(err)}`,
      {
        cause: err,
      },
    );
  }
  throw new JweError(ErrorCode.INVALID_KEY, 'expected a KeyObject, JWK, or PEM string for asymmetric key management.');
}

/**
 * Normalise caller-supplied key material to a private `KeyObject` (used
 * when decrypting).
 *
 * @param {KeyInput} key
 * @returns {KeyObject}
 */
export function normalizePrivateKey(key) {
  if (key instanceof KeyObject) {
    if (key.type === 'private') {
      return key;
    }
    throw new JweError(ErrorCode.INVALID_KEY, `decryption needs a private key, got a ${key.type} key.`);
  }
  try {
    if (isObject(key)) {
      const jwk = /** @type {import('node:crypto').JsonWebKey} */ (key);
      if (!isString(jwk.d)) {
        throw new JweError(ErrorCode.INVALID_KEY, 'decryption needs a private JWK (missing "d").');
      }
      return imports.object(jwk, `priv:${jwkFingerprint(/** @type {Record<string, unknown>} */ (key))}`, () =>
        createPrivateKey({ key: jwk, format: 'jwk' }),
      );
    }
    if (isString(key)) {
      const pem = /** @type {string} */ (key);
      return imports.string(pem, 'priv', () => createPrivateKey(pem));
    }
  } catch (err) {
    if (err instanceof JweError) {
      throw err;
    }
    throw new JweError(
      ErrorCode.INVALID_KEY,
      `could not read private key — ${err instanceof Error ? err.message : String(err)}`,
      {
        cause: err,
      },
    );
  }
  throw new JweError(ErrorCode.INVALID_KEY, 'expected a KeyObject, JWK, or PEM string for asymmetric key management.');
}

/**
 * Assert a public key is RSA and (best-effort) at least 2048-bit, per
 * RFC 7518 §4.3 guidance.
 *
 * @param {KeyObject} key
 */
export function assertRsaPublicKey(key) {
  if (key.asymmetricKeyType !== 'rsa') {
    throw new JweError(
      ErrorCode.INVALID_KEY,
      `RSA-OAEP requires an RSA key, got ${key.asymmetricKeyType ?? 'a non-asymmetric key'}.`,
    );
  }
  const modulusLength = weakRsaModulus(key);
  if (modulusLength !== undefined) {
    throw new JweError(
      ErrorCode.INVALID_KEY,
      `RSA-OAEP requires a modulus of at least 2048 bits, got ${modulusLength}.`,
    );
  }
}

/**
 * Enforce what a JWK says it is for (RFC 7517 §4.2-4.4) before using it
 * as a JWE key: `use` must be `enc`, `alg` must match the JWE `alg`, and
 * `key_ops` must permit the operation. Non-JWK input is unaffected.
 *
 * @param {KeyInput} key
 * @param {{ alg: string, kind: string }} alg
 * @param {'encrypt' | 'decrypt'} direction
 */
export function assertJwkUsage(key, alg, direction) {
  if (!isObject(key) || key instanceof KeyObject || isBytes(key)) {
    return;
  }
  const jwk = /** @type {Record<string, unknown>} */ (key);
  if (isString(jwk.alg) && jwk.alg !== alg.alg) {
    throw new JweError(ErrorCode.INVALID_KEY, `JWK is for alg ${jwk.alg}; cannot use it for ${alg.alg}.`);
  }
  if (jwk.use !== undefined && jwk.use !== 'enc') {
    throw new JweError(ErrorCode.INVALID_KEY, `JWK use=${JSON.stringify(jwk.use)} is not an encryption key.`);
  }
  if (!Array.isArray(jwk.key_ops)) {
    return;
  }
  const ops = direction === 'encrypt' ? ENCRYPT_OPS : DECRYPT_OPS;
  const accepted = ops[alg.kind] ?? [];
  // An ECDH-ES public key carries an empty key_ops (RFC 7518 §6.2) — only the private side is checked.
  if (alg.kind === 'ecdh' && direction === 'encrypt') {
    return;
  }
  if (!jwk.key_ops.some(op => accepted.includes(op))) {
    throw new JweError(
      ErrorCode.INVALID_KEY,
      `JWK key_ops does not permit ${direction} with ${alg.alg} (needs one of ${accepted.join(', ')}).`,
    );
  }
}

/** @type {Record<string, string[]>} */
const ENCRYPT_OPS = { dir: ['encrypt'], aeskw: ['wrapKey', 'encrypt'], rsa: ['wrapKey', 'encrypt'] };
/** @type {Record<string, string[]>} */
const DECRYPT_OPS = {
  dir: ['decrypt'],
  aeskw: ['unwrapKey', 'decrypt'],
  rsa: ['unwrapKey', 'decrypt'],
  ecdh: ['deriveKey', 'deriveBits'],
};
