/**
 * **UNVERIFIED** PASETO inspection — reads a token's version, purpose,
 * and footer **without any key and without authenticating anything**.
 *
 * The footer is PASETO's out-of-band metadata channel (§Payload
 * Processing): it is authenticated by the MAC / signature but readable
 * before verification, which is exactly what you need to pick a key by
 * `kid` before calling `decrypt` / `verify`.
 *
 * Never gate authorisation on this. The payload is deliberately not
 * returned — for `v4.local` it is encrypted, and for `v4.public` it is
 * unverified, so acting on it would defeat the point.
 */

import { isString } from '@exortek/shared/predicates';

import { splitToken } from './internal/token.js';
import { assertTokenSize, DEFAULT_MAX_TOKEN_SIZE } from './internal/size.js';
import { PasetoError, ErrorCode } from './internal/errors.js';

/**
 * @typedef {Object} DecodedPaseto
 * @property {string} version                         'v4'
 * @property {string} purpose                         'local' | 'public'
 * @property {Record<string, unknown> | string | undefined} footer
 *   The decoded footer — a parsed object when it is JSON, the raw string
 *   otherwise, or `undefined` when the token carries no footer. This differs
 *   from `decrypt` / `verify` with `complete: true`, which always return the
 *   footer as a string (`''` when there is none) and never parse it.
 */

/**
 * Read `{ version, purpose, footer }` from a token without verifying it.
 *
 * @param {string} token
 * @param {{ maxTokenSize?: number }} [options]
 * @returns {DecodedPaseto}
 */
export function decode(token, options = {}) {
  if (!isString(token) || token.length === 0) {
    throw new PasetoError(ErrorCode.INVALID_TOKEN, 'decode: expected a non-empty string token');
  }
  assertTokenSize(token, options.maxTokenSize ?? DEFAULT_MAX_TOKEN_SIZE);

  const { version, purpose, footer: bytes } = splitToken(token, 'decode: not a compact PASETO token');
  if (version !== 'v4' || (purpose !== 'local' && purpose !== 'public')) {
    throw new PasetoError(ErrorCode.INVALID_TOKEN, `decode: unsupported version/purpose '${version}.${purpose}'`);
  }

  let footer;
  if (bytes.length > 0) {
    const text = bytes.toString('utf8');
    const trimmed = text.trimStart();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        footer = JSON.parse(text);
      } catch {
        footer = text;
      }
    } else {
      footer = text;
    }
  }

  return { version, purpose, footer };
}
