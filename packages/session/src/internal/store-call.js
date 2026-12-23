/**
 * Every store call in this package goes through {@link callStore}, so a store
 * failure reaches the caller as `SessionError`.
 */

import { isFunction } from '@exortek/shared/predicates';
import { makeCallStore } from '@exortek/shared/store-error';

import { SessionError, ErrorCode } from '../errors.js';

export const callStore = makeCallStore({
  PackageError: SessionError,
  storeError: (message, extra) => new SessionError(ErrorCode.STORE_ERROR, message, extra),
});

const STORE_METHODS = [
  'get',
  'put',
  'update',
  'revoke',
  'consume',
  'revokeAllForUser',
  'revokeAllExcept',
  'listByUser',
  'countActive',
  'setUserCutoff',
  'getUserCutoff',
];

/**
 * The store as the manager sees it: same methods, failures typed. Optional
 * methods the store lacks stay absent, so feature detection keeps working.
 *
 * @param {import('../stores/memory.js').SessionStore} store
 * @returns {import('../stores/memory.js').SessionStore}
 */
export function guardStore(store) {
  const guarded = /** @type {Record<string, unknown>} */ ({});
  for (const name of STORE_METHODS) {
    if (isFunction(/** @type {any} */ (store)?.[name])) {
      guarded[name] = (/** @type {unknown[]} */ ...args) =>
        callStore(`session.store.${name}`, () => /** @type {any} */ (store)[name](...args));
    }
  }
  return /** @type {import('../stores/memory.js').SessionStore} */ (guarded);
}
