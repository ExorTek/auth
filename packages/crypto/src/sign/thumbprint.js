import crypto from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';
import { assertEncoding, assertOptionalObject, unsupportedAlgorithm } from '../internal/guards.js';
import { isObject } from '@exortek/shared/predicates';
import { encodeOutput } from '../internal/output.js';
import { isSha2Digest } from '../internal/digests.js';

/**
 * @typedef {object} ThumbprintOptions
 * @property {'sha256' | 'sha384' | 'sha512'}            [hash='sha256'] Digest algorithm.
 * @property {'hex' | 'base64' | 'base64url' | 'buffer'}  [encoding='base64url']
 *                                                                       Output format —
 *                                                                       base64url matches
 *                                                                       the JWT `kid`
 *                                                                       convention.
 */

/**
 * Compute a stable, short SPKI fingerprint of a public key, for key-rotation
 * dashboards and for `kid` values you assign and read yourself.
 *
 * It hashes the SubjectPublicKeyInfo DER (Node's `.export` of the public key
 * in `spki` form) and encodes the digest as base64url by default. Two callers
 * with the same public key produce the same value; a different public key
 * produces a different one.
 *
 * Accepts either a public KeyObject or a private KeyObject (same value as for
 * the paired public key).
 *
 * **Not an RFC 7638 JWK thumbprint:** the two give different values for the
 * same key. For JOSE `kid` interop use `thumbprint` from `@exortek/jwk`.
 *
 * @param {import('node:crypto').KeyObject} key
 * @param {ThumbprintOptions}               [options]
 * @returns {string | Buffer}   Key fingerprint (base64url string by default).
 * @throws {CryptoError} `INVALID_KEY` if `key` is not a KeyObject;
 *                       `UNSUPPORTED_ALGORITHM` if `options.hash` is not recognised.
 *
 * @example
 * const kp = await generateSignKeyPair('es256')
 * const kid = thumbprint(kp.publicKey)   // a key id of your own, not RFC 7638
 * const header = { alg: 'ES256', typ: 'JWT', kid }   // read back by your own verifier
 *
 * @example
 * // Key rotation dashboard — human-readable short fingerprint.
 * thumbprint(kp.publicKey, { encoding: 'hex' }).slice(0, 16)  // '3a7f8b2c...'
 */
export function thumbprint(key, options) {
  if (!key || !isObject(key) || (key.type !== 'public' && key.type !== 'private')) {
    throw new CryptoError(
      ErrorCode.INVALID_KEY,
      'thumbprint key must be a public or private KeyObject — generate one via await generateSignKeyPair(algo), or import a PEM with crypto.createPublicKey(pem)',
    );
  }
  assertOptionalObject(options, 'options');
  const hash = options?.hash ?? 'sha256';
  if (!isSha2Digest(hash)) {
    throw unsupportedAlgorithm(`options.hash must be 'sha256', 'sha384', or 'sha512'; got ${JSON.stringify(hash)}`);
  }
  const encoding = options?.encoding ?? 'base64url';
  assertEncoding(encoding, 'options.encoding');

  // Derive public form when a private key is supplied — the paired public
  // key is what identifies the key across systems.
  const publicKey = key.type === 'private' ? crypto.createPublicKey(key) : key;

  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const digest = crypto.createHash(hash).update(spki).digest();
  return encodeOutput(digest, encoding);
}
