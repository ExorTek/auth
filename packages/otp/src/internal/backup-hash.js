import { toBuffer } from '@exortek/shared/bytes';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { createHmac } from 'node:crypto';
import { isArray, isString } from '@exortek/shared/predicates';
import { invalidArgument, assertObject, assertNonEmptyString } from './guards.js';
import { normalizeBackupCode } from './backup-compare.js';

/** @typedef {import('../backup.js').BackupCodeStore} BackupCodeStore */

// HASHED CODES

const MIN_SECRET_BYTES = 32;
const HASH_LABEL = 'exortek-otp-backup-v1\0';

function backupKey(/** @type {string | Buffer | Uint8Array} */ secret) {
  const bytes = isString(secret) ? Buffer.from(secret, 'utf8') : secret;
  if (!(bytes instanceof Uint8Array) || bytes.length < MIN_SECRET_BYTES) {
    throw invalidArgument(`backup code secret must be a string or Buffer of at least ${MIN_SECRET_BYTES} bytes`);
  }
  return bytes;
}

/**
 * Hash one backup code for storage: HMAC-SHA256 keyed with a server
 * secret, over the normalised code, base64url. Store this, never the
 * plaintext. Deterministic, so a candidate can be hashed and looked up.
 *
 * Keep the secret outside the database that holds the hashes, and note
 * the codes themselves are short: pair verification with a rate limit
 * (see {@link backupPresets}).
 *
 * @param {string} code
 * @param {string | Buffer | Uint8Array} secret  Server secret, at least 32 bytes.
 * @returns {string}
 * @throws {OtpError} `INVALID_ARGUMENT` for an empty code or short secret.
 */
export function hashBackupCode(code, secret) {
  const key = backupKey(secret);
  const normalized = normalizeBackupCode(code);
  if (normalized.length === 0) {
    throw invalidArgument('hashBackupCode.code must be a non-empty string');
  }
  return createHmac('sha256', key)
    .update(HASH_LABEL + normalized)
    .digest('base64url');
}

/**
 * Hash a list of backup codes with {@link hashBackupCode}.
 *
 * @param {string[]} codes
 * @param {string | Buffer | Uint8Array} secret
 * @returns {string[]}
 */
export function hashBackupCodes(codes, secret) {
  if (!isArray(codes)) {
    throw invalidArgument('hashBackupCodes.codes must be an array');
  }
  return codes.map(code => hashBackupCode(code, secret));
}

/**
 * Timing-safe scan of a candidate against a list of hashed codes
 * ({@link hashBackupCodes}). Every entry is compared even after a match.
 * Returns the index of the match or `null`. This only finds the code;
 * single use still needs an atomic delete, see {@link consumeBackupCode}.
 *
 * @param {string} candidate
 * @param {string[]} hashedList
 * @param {string | Buffer | Uint8Array} secret
 * @returns {number | null}
 */
export function verifyHashedBackupCode(candidate, hashedList, secret) {
  const key = backupKey(secret);
  if (!isArray(hashedList) || hashedList.length === 0 || normalizeBackupCode(candidate).length === 0) {
    return null;
  }
  const hashed = hashBackupCode(candidate, key);
  let matchIndex = null;
  for (let i = 0; i < hashedList.length; i++) {
    const stored = hashedList[i];
    const eq = isString(stored) && timingSafeEqual(toBuffer(hashed, 'a'), toBuffer(stored, 'b'));
    if (eq && matchIndex === null) {
      matchIndex = i;
    }
  }
  return matchIndex;
}

/**
 * Verify and spend a backup code in one step. Resolves `true` only for the
 * single caller whose `store.remove` actually deleted the hash, so
 * concurrent submissions of one code cannot all succeed. `store.remove`
 * may resolve a boolean or the number of deleted entries (Redis `SREM`,
 * a SQL row count); any other reply throws `INVALID_ARGUMENT`.
 *
 * @param {string} candidate
 * @param {{ store: BackupCodeStore, key: string, secret: string | Buffer | Uint8Array }} options
 * @returns {Promise<boolean>}
 */
export async function consumeBackupCode(candidate, options) {
  assertObject(options, 'consumeBackupCode.options');
  assertNonEmptyString(options.key, 'consumeBackupCode.options.key');
  if (typeof options.store?.remove !== 'function') {
    throw invalidArgument('consumeBackupCode.options.store must provide a remove(key, hash) function');
  }
  const key = backupKey(options.secret);
  if (normalizeBackupCode(candidate).length === 0) {
    return false;
  }
  const removed = await options.store.remove(options.key, hashBackupCode(candidate, key));
  if (removed === true || removed === false) {
    return removed;
  }
  // An atomic delete reports a count: Redis SREM resolves 1 / 0, a SQL
  // DELETE a row count. Accept that shape so the store can return the
  // driver's reply as is; refuse anything else so a store that answers
  // with a different contract fails loudly instead of burning the code
  // and reporting it as wrong.
  if (Number.isSafeInteger(removed) && removed >= 0) {
    return removed > 0;
  }
  throw invalidArgument(
    'consumeBackupCode.options.store.remove must resolve to a boolean or to the number of deleted entries',
  );
}
