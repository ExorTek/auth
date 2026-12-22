/**
 * Compact PASETO splitting, shared by `decode` and the v4 decrypt / verify
 * paths so all three accept the same spellings of a token.
 */

import * as b64 from './base64url.js';
import { PasetoError, ErrorCode } from './errors.js';

/**
 * Split `version.purpose.body[.footer]`. base64url never contains '.', so
 * anything outside 3–4 segments is malformed.
 *
 * @param {string} token
 * @param {string} mismatch  Error message when the segment count is wrong.
 * @returns {{ version: string, purpose: string, header: string, body: string, footer: Buffer }}
 *   `footer` is empty when the token carries none.
 */
export function splitToken(token, mismatch) {
  const parts = token.split('.');
  if (parts.length < 3 || parts.length > 4) {
    throw new PasetoError(ErrorCode.INVALID_TOKEN, mismatch);
  }
  // An empty fourth segment (`…body.`) is not "no footer": accepting it
  // would give one token two valid spellings.
  if (parts.length === 4 && parts[3].length === 0) {
    throw new PasetoError(ErrorCode.INVALID_TOKEN, 'token has an empty footer segment');
  }
  const [version, purpose, body] = parts;
  const footer = parts.length === 4 ? b64.decode(parts[3]) : Buffer.alloc(0);
  return { version, purpose, header: `${version}.${purpose}.`, body, footer };
}

/**
 * Parse `text` when it holds a JSON object or array, else return it as is.
 *
 * @param {string} text
 * @returns {any}
 */
export function parseMaybeJson(text) {
  const trimmed = text.trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }
  return text;
}
