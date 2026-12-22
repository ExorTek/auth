import { parseCookies as sharedParseCookies, serialiseCookie as sharedSerialiseCookie } from '@exortek/shared/cookie';

import { invalidArgument } from '../internal/guards.js';

/**
 * @param {string} name
 * @param {string} value
 * @param {import('@exortek/shared/cookie').CookieOptions} [opts]
 * @returns {string}
 */
export function serializeCookie(name, value, opts) {
  try {
    return sharedSerialiseCookie(name, value, opts);
  } catch (err) {
    throw invalidArgument(err instanceof Error ? err.message : String(err), { cause: err });
  }
}

export const parseCookies = sharedParseCookies;
