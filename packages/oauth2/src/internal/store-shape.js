/**
 * The one duck-type test for injected stores.
 */
import { isFunction, isObject } from '@exortek/shared/predicates';

/**
 * @param {unknown} store
 * @param {string[]} methods
 * @returns {boolean}
 */
export function isStoreShaped(store, methods) {
  return isObject(store) && methods.every(m => isFunction(/** @type {Record<string, unknown>} */ (store)[m]));
}
