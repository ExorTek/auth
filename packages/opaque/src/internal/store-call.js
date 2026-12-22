/**
 * Every store call in this package goes through {@link callStore}, so a store
 * failure reaches the caller as `OpaqueError`.
 */

import { makeCallStore } from '@exortek/shared/store-error';

import { OpaqueError, ErrorCode } from '../errors.js';

export const callStore = makeCallStore({
  PackageError: OpaqueError,
  storeError: (message, extra) => new OpaqueError(ErrorCode.STORE_ERROR, message, extra),
  storeFull: (message, extra) => new OpaqueError(ErrorCode.STORE_FULL, message, extra),
});
