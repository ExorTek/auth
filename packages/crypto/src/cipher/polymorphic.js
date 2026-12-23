import { encryptSymmetric, decryptSymmetric } from './symmetric.js';
import { encryptAsymmetric, decryptAsymmetric } from './asymmetric.js';
import { invalidArgument, invalidKey } from '../internal/guards.js';
import { describeKeyProblem } from '../internal/key-object.js';
import { isObject, isString } from '@exortek/shared/predicates';

/** @typedef {import('./asymmetric.js').AsymmetricOptions} AsymmetricOptions */

/**
 * Any KeyObject — the caller then dispatches on `key.type`.
 *
 * @param {unknown} key
 */
function assertAnyKeyObject(key) {
  if (!key || !isObject(key) || !isString(/** @type {any} */ (key).type)) {
    throw invalidKey(`key must be a KeyObject; ${describeKeyProblem(key)}`);
  }
}

/**
 * RSA-OAEP has no associated data. Refuse `aad` rather than drop it: a caller
 * that binds a context through `aad` would otherwise get a ciphertext that
 * is not bound to anything.
 *
 * @param {unknown} options
 */
function assertNoAad(options) {
  if (isObject(options) && /** @type {{ aad?: unknown }} */ (options).aad !== undefined) {
    throw invalidArgument(
      'options.aad is not supported with an asymmetric (RSA-OAEP) key; RSA-OAEP has no associated data',
    );
  }
}

/**
 * Polymorphic encrypt — dispatches based on the key type.
 *
 *   • `secret` KeyObject → symmetric AEAD/CBC (returns `{ ciphertext, iv, tag }`)
 *   • `public` KeyObject → RSA-OAEP (returns a `Buffer`); `options.aad` is
 *     refused with `INVALID_ARGUMENT` because RSA-OAEP has no associated data
 *
 * When the payload shape matters at the call site, prefer the explicit
 * {@link encryptSymmetric} / {@link encryptAsymmetric} variants — the
 * return type is unambiguous and IDE tooling works better.
 *
 * @param {string | Buffer | Uint8Array} data
 * @param {import('node:crypto').KeyObject} key
 * @param {object} [options]
 * @returns {ReturnType<typeof encryptSymmetric> | Buffer}
 */
export function encrypt(data, key, options) {
  assertAnyKeyObject(key);
  if (key.type === 'secret') {
    return encryptSymmetric(data, key, options);
  }
  if (key.type === 'public') {
    assertNoAad(options);
    return encryptAsymmetric(data, key, {
      algo: /** @type {AsymmetricOptions | undefined} */ (options)?.algo ?? 'rsa-oaep-256',
    });
  }
  throw invalidKey(
    `encrypt requires a secret (symmetric) or public (asymmetric) KeyObject; got a ${key.type} KeyObject`,
  );
}

/**
 * Polymorphic decrypt — dispatches based on the key type.
 *
 * When the input shape matters at the call site, prefer the explicit
 * {@link decryptSymmetric} / {@link decryptAsymmetric} variants.
 *
 * @param {Buffer | Uint8Array} ciphertext
 * @param {import('node:crypto').KeyObject} key
 * @param {object} options
 * @returns {Buffer}
 */
export function decrypt(ciphertext, key, options) {
  assertAnyKeyObject(key);
  if (key.type === 'secret') {
    return decryptSymmetric(ciphertext, key, /** @type {import('./symmetric.js').DecryptOptions} */ (options));
  }
  if (key.type === 'private') {
    assertNoAad(options);
    return decryptAsymmetric(ciphertext, key, {
      algo: /** @type {AsymmetricOptions | undefined} */ (options)?.algo ?? 'rsa-oaep-256',
    });
  }
  throw invalidKey(
    `decrypt requires a secret (symmetric) or private (asymmetric) KeyObject; got a ${key.type} KeyObject`,
  );
}
