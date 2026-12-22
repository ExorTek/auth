/**
 * base64url for passkey: the shared strict codec plus tolerance for canonical
 * `=` padding, which clients still send and passkey has always accepted.
 */

import { encode, decode as decodeUnpadded } from '@exortek/shared/base64url';

export { encode };

/**
 * @param {string} text  unpadded, or padded with exactly the `=` count its length calls for
 * @returns {Buffer}
 * @throws {Error}  on anything else; callers turn it into their `PasskeyError`
 */
export function decode(text) {
  let end = text.length;
  while (end > 0 && text.length - end < 2 && text[end - 1] === '=') {
    end -= 1;
  }
  if (end < text.length && text.length % 4 !== 0) {
    throw new Error('base64url.decode: wrong number of = padding characters');
  }
  return decodeUnpadded(text.slice(0, end));
}
