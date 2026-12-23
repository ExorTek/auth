/**
 * Every store call in this package goes through {@link callStore}, so a store
 * failure reaches the caller as `ApiKeyError`.
 */

import { makeCallStore } from '@exortek/shared/store-error';

import { ApiKeyError, ErrorCode } from '../errors.js';

export const callStore = makeCallStore({
  PackageError: ApiKeyError,
  storeError: (message, extra) => new ApiKeyError(ErrorCode.STORE_ERROR, message, extra),
  storeFull: (message, extra) => new ApiKeyError(ErrorCode.STORE_FULL, message, extra),
});
