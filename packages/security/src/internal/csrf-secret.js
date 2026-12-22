import { isBytes, isString } from '@exortek/shared/predicates';

import { invalidArgument } from './guards.js';

/**
 * The one CSRF secret check, shared by the `csrf` primitives and the
 * middleware so both accept the same types.
 *
 * @param {unknown} secret
 * @param {string} name  Option path, for the error message.
 */
export function assertSecret(secret, name) {
  if (!isString(secret) && !isBytes(secret)) {
    throw invalidArgument(
      `${name} must be a non-empty string or Buffer of at least 32 bytes — got ${secret === null ? 'null' : typeof secret}`,
    );
  }
  const len = isString(secret) ? Buffer.byteLength(secret) : secret.length;
  if (len < 32) {
    throw invalidArgument(
      `${name} must be at least 32 bytes of entropy; got ${len}. Generate one with: node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`,
    );
  }
}
