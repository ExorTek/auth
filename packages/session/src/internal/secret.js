import { MIN_SECRET_BYTES, secretByteLength } from '@exortek/shared/secret';

import { invalidArgument } from './guards.js';

/**
 * Session and trusted-device cookies are sealed under this secret; an
 * empty or short one makes them forgeable. Fail at configuration time
 * rather than at the first seal.
 *
 * @param {string | Uint8Array} secret
 * @param {string} name
 */
export function assertSecretLength(secret, name) {
  const length = secretByteLength(secret);
  if (length < MIN_SECRET_BYTES) {
    throw invalidArgument(`${name} entries must be at least ${MIN_SECRET_BYTES} bytes; got ${length}`);
  }
}
