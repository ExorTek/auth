/**
 * Every store call in this package goes through {@link callStore}, so a store
 * failure reaches the caller as `MagicLinkError`.
 */

import { makeCallStore } from '@exortek/shared/store-error';

import { MagicLinkError, ErrorCode } from '../errors.js';

export const callStore = makeCallStore({
  PackageError: MagicLinkError,
  storeError: (message, extra) => new MagicLinkError(ErrorCode.STORE_ERROR, message, extra),
  storeFull: (message, extra) => new MagicLinkError(ErrorCode.STORE_FULL, message, extra),
});
