/**
 * Call-time failures of a shared store (a rejected EVAL, a dropped
 * connection). They are outages, not bad arguments, and the raw driver error
 * never reaches the caller: the binding package's `wrapRuntime` builds its
 * own `STORE_ERROR`, and without one the {@link StoreError} below is thrown.
 */

import { isStoreFull } from './bounded-map.js';
import { BaseError } from './errors.js';

export const STORE_ERROR = 'STORE_ERROR';

/**
 * Branch on `err.code === 'STORE_ERROR'`, not `instanceof`: this module is
 * inlined into every package's bundle, so class identity differs per copy.
 */
export class StoreError extends BaseError {
  static statuses = { [STORE_ERROR]: 500 };
}

/**
 * @typedef {(message: string, extra: { cause: unknown }) => Error} WrapRuntimeFn
 *   Constructs (never throws) the binding package's store error.
 */

/**
 * Run one store operation, turning whatever it rejects with into a store error.
 *
 * @template T
 * @param {string} label  Names the operation in the message.
 * @param {WrapRuntimeFn | undefined} wrapRuntime
 * @param {() => Promise<T>} operation
 * @returns {Promise<T>}
 */
export async function runStoreOp(label, wrapRuntime, operation) {
  try {
    return await operation();
  } catch (err) {
    const message = `${label} failed — ${err instanceof Error ? err.message : String(err)}`;
    throw wrapRuntime ? wrapRuntime(message, { cause: err }) : new StoreError(STORE_ERROR, message, { cause: err });
  }
}

/**
 * The core-level counterpart of {@link runStoreOp}: every store call a package
 * makes goes through it, so a custom store's failure reaches the caller as the
 * package's own error with the original on `cause`. An error that already is
 * the package's passes through unchanged (its Redis stores throw those).
 *
 * @param {object} errors
 * @param {Function} errors.PackageError  The package's error class.
 * @param {WrapRuntimeFn} errors.storeError  Builds its `STORE_ERROR`.
 * @param {WrapRuntimeFn} [errors.storeFull]  Builds its `STORE_FULL`; without
 *   it a full store is reported as `STORE_ERROR`.
 * @returns {<T>(where: string, operation: () => T | Promise<T>) => Promise<T>}
 */
export function makeCallStore({ PackageError, storeError, storeFull }) {
  return async function callStore(where, operation) {
    try {
      return await operation();
    } catch (err) {
      if (err instanceof PackageError) {
        throw err;
      }
      const build = storeFull && isStoreFull(err) ? storeFull : storeError;
      throw build(`${where} failed: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
    }
  };
}
