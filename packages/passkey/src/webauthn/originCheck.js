/**
 * Origin comparison for `clientData.origin`.
 *
 * `expectedOrigin` accepts three shapes:
 *   - a single string          → exact equality
 *   - a string[]               → any-of
 *   - a RegExp                 → must match all of `actual` (implicitly
 *                                anchored with ^(?:…)$)
 *
 * String comparison is exact — we do NOT normalise scheme, host
 * case, or trailing slashes. A trailing slash on origin would
 * violate WHATWG URL and no browser produces it; case differences
 * in scheme or host don't occur in practice either. Native app
 * origins (`android:apk-key-hash:*`, `ios:bundle-id:*`) are opaque
 * strings — no URL parsing on those.
 */

import { PasskeyError, ErrorCode } from '../errors.js';
import { isString, isArray } from '@exortek/shared/predicates';

/**
 * @param {string} actual
 * @param {string | string[] | RegExp} expected
 * @returns {boolean}
 */
export function matchesOrigin(actual, expected) {
  if (!isString(actual)) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'originCheck: actual must be a string');
  }
  if (isString(expected)) {
    return actual === expected;
  }
  if (isArray(expected)) {
    for (const candidate of expected) {
      if (!isString(candidate)) {
        throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'originCheck: expected[] entries must all be strings');
      }
      if (actual === candidate) {
        return true;
      }
    }
    return false;
  }
  if (expected instanceof RegExp) {
    // An origin is only trusted when the pattern matches all of it: an
    // unanchored /https:\/\/example\.com/ would also accept
    // https://example.com.attacker.net. Recompile as ^(?:source)$ so a
    // partial pattern, or an alternation anchored on one side only, cannot
    // match a substring. The compiled copy drops g/y (a stateful lastIndex
    // would make results alternate across ceremonies) and m (so ^ and $
    // cannot match one line of a multi-line string).
    const stateless = new RegExp(`^(?:${expected.source})$`, expected.flags.replace(/[gym]/g, ''));
    return stateless.test(actual);
  }
  throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'originCheck: expected must be string, string[], or RegExp');
}
