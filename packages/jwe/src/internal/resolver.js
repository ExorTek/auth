/**
 * Decrypt-side key resolver — adapter over the shared implementation.
 * `unwrapCek` already normalises the key and checks a JWK's `use` / `key_ops`,
 * so the resolver only selects: it hands back the caller's key untouched.
 * Missing-key failures raised by the shared resolver are wrapped into
 * {@link ErrorCode.KEY_NOT_FOUND}.
 */

import { createKeyResolver } from '@exortek/shared/key-resolver';
import { isObject } from '@exortek/shared/predicates';

import { JweError, ErrorCode } from './errors.js';

/**
 * @typedef {import('./keys.js').KeyInput} KeyInput
 * @typedef {(header: Record<string, unknown>) => KeyInput | Promise<KeyInput>} KeyResolverFn
 * @typedef {KeyInput | KeyInput[] | Array<{ kid: string, key: KeyInput }> | KeyResolverFn} DecryptKey
 */

const _resolveKey = createKeyResolver(/** @type {any} */ ((/** @type {unknown} */ key) => key));

/**
 * @param {DecryptKey} keyish
 * @param {Record<string, unknown>} header
 * @param {string} alg
 * @returns {Promise<KeyInput>}
 */
export async function resolveKey(keyish, header, alg) {
  try {
    return /** @type {KeyInput} */ (
      /** @type {unknown} */ (await _resolveKey(/** @type {any} */ (keyish), header, alg))
    );
  } catch (err) {
    if (isObject(err) && 'keyNotFound' in err) {
      throw new JweError(ErrorCode.KEY_NOT_FOUND, /** @type {Error} */ (err).message);
    }
    throw err;
  }
}
