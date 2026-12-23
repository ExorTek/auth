import { createHash, createHmac } from 'node:crypto';
import { PasswordError, ErrorCode } from '../errors.js';
import { invalidArgument } from './guards.js';

// The infamous 72-byte input limit of the original Blowfish key schedule.
// bcrypt silently truncates longer input; passwords beyond this length
// are mapped to their first-72-bytes prefix — meaning a 100-char password
// hashes identically to its first 72 chars. Three ways out:
//
//   'prehash-v2' — HMAC-SHA-256 (fixed, domain-separated key) the password
//                first, then bcrypt the digest. Every byte contributes and
//                the digest is NOT a plain SHA-256, so a breached unsalted
//                SHA-256 of the passphrase is not a password-equivalent
//                ("hash shucking"). The default here.
//   'prehash'  — Legacy v1: plain SHA-256, base64. Kept so existing long-
//                password hashes keep verifying; `verify` falls back to it
//                when no `mode` is given. New hashes should use 'prehash-v2'.
//   'strict'   — Refuse passwords longer than 72 bytes. Safest, but the
//                caller has to reject the request explicitly at the API
//                layer.
//   'truncate' — Match bcrypt's own historical behaviour (silent truncate).
//                Included only so you can round-trip against hashes
//                produced by other libraries; do NOT choose this for new
//                deployments. The whole input goes to bcrypt, which cuts
//                it at byte 72 itself: cutting here and decoding the
//                prefix would turn a character split at the boundary into
//                U+FFFD and no longer match other implementations.
export const BCRYPT_MAX_INPUT_BYTES = 72;
const PREHASH_V2_KEY = 'exortek-password-bcrypt-prehash-v1';

/**
 * Prepare a password for bcrypt input honouring the configured `mode`.
 * Returns the exact string / buffer that gets passed to the bcrypt call.
 *
 * @param {Buffer} bytes
 * @param {string} mode
 * @returns {Buffer | string}
 */
export function preparePasswordForBcrypt(bytes, mode) {
  if (bytes.length <= BCRYPT_MAX_INPUT_BYTES) {
    return bytes;
  }
  if (mode === 'prehash-v2') {
    // Keyed + domain-separated: base64(HMAC-SHA-256). A fixed public key
    // already defeats replaying plain-SHA-256 breach corpora.
    return createHmac('sha256', PREHASH_V2_KEY).update(bytes).digest('base64');
  }
  if (mode === 'prehash') {
    // Legacy v1. SHA-256 → 32 bytes → base64 → 44 chars, comfortably within bcrypt's
    // 72-byte budget while collapsing arbitrary-length input into a
    // fixed-size domain. Encoding as base64 (rather than hex) keeps
    // more entropy per byte.
    return createHash('sha256').update(bytes).digest('base64');
  }
  if (mode === 'strict') {
    throw new PasswordError(
      ErrorCode.PASSWORD_TOO_LONG,
      `bcrypt rejects passwords over ${BCRYPT_MAX_INPUT_BYTES} bytes in 'strict' mode (input was ${bytes.length} bytes). Enable 'prehash' mode to allow arbitrary-length input, or use scrypt / argon2id which have no such limit.`,
      { details: { bytes: bytes.length, maxBytes: BCRYPT_MAX_INPUT_BYTES } },
    );
  }
  if (mode === 'truncate') {
    return bytes;
  }
  throw invalidArgument(`bcrypt.options.mode must be ${BCRYPT_MODES.map(m => `'${m}'`).join(' | ')}; got '${mode}'`);
}

export const BCRYPT_MODES = Object.freeze(['prehash-v2', 'prehash', 'strict', 'truncate']);

/**
 * Validate a verify-side mode option: one mode or a non-empty list of
 * modes, tried in order. `undefined` means the default order.
 *
 * @param {unknown} mode
 * @param {string} path
 * @returns {string[] | undefined}
 */
export function resolveBcryptModes(mode, path) {
  if (mode === undefined) {
    return undefined;
  }
  const modes = Array.isArray(mode) ? mode : [mode];
  if (modes.length === 0 || !modes.every(m => BCRYPT_MODES.includes(m))) {
    throw invalidArgument(
      `${path} must be one of ${BCRYPT_MODES.map(m => `'${m}'`).join(' | ')} or a non-empty list of them; got ${JSON.stringify(mode)}`,
    );
  }
  return modes;
}
