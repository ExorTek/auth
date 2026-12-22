import { parseCookies as sharedParseCookies, serialiseCookie as sharedSerialiseCookie } from '@exortek/shared/cookie';

import { invalidArgument } from '../internal/guards.js';

export function serializeCookie(name, value, opts) {
  try {
    return sharedSerialiseCookie(name, value, opts);
  } catch (err) {
    throw invalidArgument(err instanceof Error ? err.message : String(err), { cause: err });
  }
}

export const parseCookies = sharedParseCookies;
