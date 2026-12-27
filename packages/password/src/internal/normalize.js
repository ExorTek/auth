import { PasswordError, ErrorCode } from '../errors.js';
import { isNull, isObject, isString, isUndefined } from '@exortek/shared/predicates';
import { invalidArgument } from './guards.js';

// A hard upper bound on password length, applied to ALL algorithms. Node
// happily hashes a 100 MB "password" — memory-hard KDFs turn that into
// hundreds of MB of allocation per request, which is trivially DoS-able.
// 1024 characters covers every legitimate passphrase (100+-word diceware
// still fits in ~600 bytes UTF-8) while shutting down the pathological
// input class.
export const MAX_PASSWORD_BYTES = 1024;

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true });

/**
 * The Unicode normalisation applied to a password before it is hashed:
 * `'NFKC'` (the default) folds compatibility variants such as full-width
 * letters and ligatures together, `'NFC'` only composes canonically
 * equivalent sequences (what NIST SP 800-63B-4 §3.1.1.2 names), and `false`
 * hashes the password as received. A hash verifies only under the form it
 * was minted with: pass the same value to hash and verify.
 *
 * @typedef {'NFKC' | 'NFC' | false} NormalizeForm
 */

const NORMALIZE_FORMS = Object.freeze(['NFKC', 'NFC', false]);

/**
 * Throw `INVALID_ARGUMENT` unless `value` is `undefined` or a
 * {@link NormalizeForm}. Called by every public entry point up front, so a
 * typo fails loudly instead of making every verify return `false`.
 *
 * @param {unknown} value
 * @param {string} name
 */
export function assertNormalizeOption(value, name) {
  if (!isUndefined(value) && !NORMALIZE_FORMS.includes(/** @type {any} */ (value))) {
    throw invalidArgument(`${name} must be 'NFKC', 'NFC' or false; got ${JSON.stringify(value)}`);
  }
}

/**
 * Normalize a user-typed password to a canonical form before hashing or
 * verifying. Fixes three real backend gotchas:
 *
 *   - **Unicode normalization.** "café" typed on iOS is one code point
 *     (composed `é`); typed on Android or macOS's dead-key input it's two
 *     (`e` + combining acute). Both look identical but hash differently.
 *     We normalize to NFKC by default so identical-looking input produces
 *     identical hashes across platforms (see {@link NormalizeForm}).
 *   - **Null bytes.** Several algorithms (notably bcrypt via C strings)
 *     silently truncate at the first NUL. Refuse rather than hash a
 *     truncated password.
 *   - **Absolute length cap.** See `MAX_PASSWORD_BYTES` — protects against
 *     DoS via a giant password field.
 *
 * The function returns a UTF-8 Buffer so downstream algorithms see a
 * stable byte view regardless of source-string encoding.
 *
 * @param {unknown} password
 * @param {{ maxBytes?: number, normalize?: NormalizeForm }} [options]
 * @returns {Buffer}
 * @throws {PasswordError}
 */
export function normalizePassword(password, options = {}) {
  if (!isString(password) && !Buffer.isBuffer(password) && !(password instanceof Uint8Array)) {
    throw invalidArgument(`password must be a string, Buffer, or Uint8Array; got ${describe(password)}`);
  }
  let str;
  if (isString(password)) {
    str = password;
  } else {
    // Bytes-in path — decode as UTF-8 so downstream normalization sees
    // real code points. Strict: a lossy decode would map every invalid
    // sequence to U+FFFD and make distinct byte strings hash identically.
    try {
      str = UTF8_STRICT.decode(password);
    } catch (cause) {
      throw invalidArgument('binary passwords must be valid UTF-8; hex/base64-encode them into a string first', {
        cause,
      });
    }
  }
  if (str.length === 0) {
    throw invalidArgument('password must not be empty');
  }
  const cap = options.maxBytes ?? MAX_PASSWORD_BYTES;
  // Check before normalizing: NFKC over a 100 MB string is itself the
  // DoS the cap exists to stop. UTF-8 is never shorter than the UTF-16
  // code-unit count, so this can only reject what the byte cap would.
  if (str.length > cap) {
    throw new PasswordError(
      ErrorCode.PASSWORD_TOO_LONG,
      `password is longer than ${cap} bytes; this limit protects against memory-hard-KDF DoS via oversized input.`,
      { details: { maxBytes: cap } },
    );
  }
  const form = options.normalize ?? 'NFKC';
  if (form !== false) {
    str = str.normalize(form);
  }
  if (str.includes('\0')) {
    throw invalidArgument(
      'password contains a NUL byte (U+0000) — several hash algorithms silently truncate at NUL. Reject at your input layer.',
    );
  }
  const bytes = Buffer.from(str, 'utf8');
  if (bytes.length > cap) {
    throw new PasswordError(
      ErrorCode.PASSWORD_TOO_LONG,
      `password is ${bytes.length} bytes after UTF-8 encoding; max is ${cap}. This limit protects against memory-hard-KDF DoS via oversized input.`,
      { details: { bytes: bytes.length, maxBytes: cap } },
    );
  }
  return bytes;
}

/** @param {unknown} v */
function describe(v) {
  if (isNull(v) || isUndefined(v)) {
    return String(v);
  }
  if (isObject(v)) {
    return v.constructor?.name ?? 'object';
  }
  return typeof v;
}
