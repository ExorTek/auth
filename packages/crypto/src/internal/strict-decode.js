import { decode as decodeUnpadded } from '@exortek/shared/base64url';
import { toBuffer } from './bytes.js';
import { CryptoError } from '../errors.js';
import { isString } from '@exortek/shared/predicates';

const HEX_RE = /^(?:[0-9a-f]{2})*$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/**
 * Decode a MAC / signature that arrived as a string, strictly. `Buffer.from`
 * stops at the first invalid hex character and ignores whitespace and
 * non-canonical trailing bits in base64, so `mac + 'zz'` or a MAC with
 * newlines would "verify" — and anything keyed on the wire string (replay
 * caches, deny lists) would see one MAC as many. Only the spelling this
 * library emits is accepted: lower-case hex, unpadded base64url, base64
 * padded to a multiple of 4. Returns `null` for anything else; callers turn
 * that into `false`.
 *
 * Bytes pass through unchanged.
 *
 * @param {unknown} value
 * @param {string}  name
 * @param {'hex' | 'base64' | 'base64url'} encoding
 * @returns {Buffer | null}
 */
export function decodeStrict(value, name, encoding) {
  if (!isString(value)) {
    return toBuffer(value, name);
  }
  if (encoding === 'hex') {
    return HEX_RE.test(value) ? Buffer.from(value, 'hex') : null;
  }
  if (encoding === 'base64url') {
    try {
      return decodeUnpadded(value);
    } catch {
      return null;
    }
  }
  if (!BASE64_RE.test(value)) {
    return null;
  }
  const bytes = Buffer.from(value, 'base64');
  // Canonical only: re-encoding must give back the input exactly.
  return bytes.toString('base64') === value ? bytes : null;
}

/**
 * Decode a token this library emitted. `Buffer.from(s, 'base64url')`
 * silently skips characters outside the alphabet and ignores padding, so
 * `t + '='`, `t + '\n'`, `' ' + t` or a stray `!` mid-token all decoded to
 * the same bytes — one sealed value with endless valid spellings (a
 * problem for anything keyed on the token string: deny lists, replay
 * caches, dedupe). Only the exact unpadded canonical form is accepted.
 *
 * @param {string} token
 * @param {string} code   error code to raise for a non-canonical token
 * @returns {Buffer}
 */
export function decodeToken(token, code) {
  try {
    return decodeUnpadded(token);
  } catch (err) {
    throw new CryptoError(code, 'token is not canonical unpadded base64url', { cause: err });
  }
}
