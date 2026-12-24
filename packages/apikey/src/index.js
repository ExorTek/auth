/**
 * `@exortek/apikey` — Stripe-style prefixed API keys with HMAC-hashed
 * storage, scope allowlists, and opt-in pepper rotation.
 *
 * See the README for the full API and worked examples.
 */

import {
  isArray,
  isBytes,
  isBuffer,
  isFunction,
  isInteger,
  isNumber,
  isObject,
  isString,
  isUndefined,
} from '@exortek/shared/predicates';

import { ApiKeyError, ErrorCode } from './errors.js';
import {
  invalidArgument,
  assertNonEmptyString,
  assertOptionalString,
  assertStore,
  assertStringArray,
  parseDuration,
} from './internal/guards.js';
import { callStore } from './internal/store-call.js';
import { hasAll } from './scopes.js';
import { assertPrefix, candidateHashesFor, hashesMatch, mask, mint, parseApiKey as parseKey } from './token.js';

export { ApiKeyError, ErrorCode } from './errors.js';
export { covers, hasAll, hasAny } from './scopes.js';
export { parseApiKey, mask } from './token.js';

// One lastUsedAt write per key per minute is enough for "last used" telemetry.
const DEFAULT_LAST_USED_THROTTLE_MS = 60_000;

/** Prefix-specific factory so `assertPrefix` throws `INVALID_PREFIX`,
 *  not the generic `INVALID_ARGUMENT`. Callers can `catch (err)` and
 *  branch on `err.code === ErrorCode.INVALID_PREFIX` — a specific
 *  code beats a generic one for pinpointing config drift. */
const invalidPrefix = (/** @type {string} */ msg) => new ApiKeyError(ErrorCode.INVALID_PREFIX, msg);

const MIN_PEPPER_BYTES = 16;

// A scope is a short token: letters, digits and `_ . * : / -`. No spaces (an
// OAuth-style scope string is space-separated), no control characters.
const SCOPE_RE = /^[A-Za-z0-9_.*:/-]{1,128}$/;
const MAX_SCOPES = 64;
const STORE_METHODS = ['put', 'getById', 'update', 'revoke', 'revokeAllForUser', 'listByUser'];

/**
 * @typedef {object} ApiKeyRecord
 * @property {string} id                      Plaintext lookup key (128-bit b64u).
 * @property {string} hash                    Storage hash of the secret (43-char b64u).
 * @property {string} prefix                  The prefix the key was minted with.
 * @property {string} userId
 * @property {string[]} scopes
 * @property {string} [name]                  Human label ("Production Backend").
 * @property {string} [environment]           `'live'` / `'test'` / caller-defined.
 * @property {Record<string, unknown>} [metadata]
 * @property {number} createdAt               ms epoch.
 * @property {number} [expiresAt]             ms epoch; absent = no expiry.
 * @property {number} [revokedAt]             ms epoch when the record was revoked.
 * @property {string} [revokedReason]
 * @property {number} [lastUsedAt]            ms epoch of the last successful verify.
 * @property {number} [pepperVersion]         Index into the peppers array that was used at mint. 0 = newest.
 */

/**
 * @typedef {object} ApiKeyStore
 * @property {(record: ApiKeyRecord) => Promise<void>} put
 * @property {(id: string) => Promise<ApiKeyRecord | null>} getById
 * @property {(id: string, patch: Partial<ApiKeyRecord>) => Promise<ApiKeyRecord | null>} update
 * @property {(id: string, reason?: string) => Promise<boolean>} revoke
 * @property {(userId: string, reason?: string) => Promise<number>} revokeAllForUser
 * @property {(userId: string) => Promise<ApiKeyRecord[]>} listByUser
 * @property {(id: string, at: number) => Promise<void>} [touch]
 *   Record `lastUsedAt` without rewriting the record. Used by
 *   `updateLastUsed`; a store without it gets `update(id, { lastUsedAt })`,
 *   which rewrites the whole record and can undo a concurrent change to it.
 */

/**
 * @typedef {object} CreateApiKeyOptions
 * @property {string} prefix                       Stripe-style; `sk_live`, `pk_test`, `svc_prod_v2`.
 * @property {string} userId
 * @property {string[]} scopes                   1-64 scopes, each 1-128 characters of `A-Z a-z 0-9 _ . * : / -`.
 * @property {string} [name]
 * @property {string} [environment]
 * @property {Record<string, unknown>} [metadata]
 * @property {string | number} [expiresIn]         `'1y'` / `'30d'` / ms integer. Omit for no expiry.
 * @property {ApiKeyStore} store
 * @property {(Buffer | Uint8Array | string)[]} [peppers]
 *   Newest first. Each ≥16 bytes. Omit for plain SHA-256 storage.
 * @property {number} [now]                        Override `Date.now()` for testing.
 */

/**
 * @typedef {object} CreateApiKeyResult
 * @property {string} key       Wire token — show ONCE to the caller and never again.
 * @property {string} id        Plaintext lookup key; safe to store / log / display.
 * @property {ApiKeyRecord} record  What was persisted to the store.
 */

/**
 * @typedef {object} VerifyApiKeyOptions
 * @property {ApiKeyStore} store
 * @property {(Buffer | Uint8Array | string)[]} [peppers]
 * @property {string[]} [requiredScopes]
 * @property {string} [expectedPrefix]             Reject a valid key whose prefix differs.
 * @property {boolean} [updateLastUsed=false]      Bump `lastUsedAt` on success (one extra store write).
 * @property {number} [lastUsedThrottleMs=60000]
 *   With `updateLastUsed`, skip the write when the stored `lastUsedAt` is
 *   less than this many ms old. `0` writes on every verify.
 * @property {number} [now]
 */

/**
 * @typedef {'malformed' | 'not_found' | 'expired' | 'revoked'
 *   | 'bad_secret' | 'prefix_mismatch' | 'missing_scope'
 *   | 'store_unavailable'} VerifyApiKeyFailureReason
 */

/**
 * @typedef {{
 *   valid: true,
 *   id: string,
 *   userId: string,
 *   scopes: string[],
 *   prefix: string,
 *   name?: string,
 *   environment?: string,
 *   metadata?: Record<string, unknown>,
 *   needsRehash?: boolean,
 * } | { valid: false, reason: VerifyApiKeyFailureReason }} VerifyApiKeyResult
 */

/**
 * Mint a new API key. The wire `key` is returned once — the caller
 * MUST show it to the end user immediately and never persist it in
 * the clear (only the storage `hash` inside the returned `record` is
 * safe to keep).
 *
 * @param {CreateApiKeyOptions} options
 * @returns {Promise<CreateApiKeyResult>}
 */
export async function createApiKey(options) {
  if (!isObject(options)) {
    throw invalidArgument('createApiKey.options must be an object');
  }
  const prefix = assertPrefix(options.prefix, 'createApiKey.options.prefix', invalidPrefix);
  assertNonEmptyString(options.userId, 'createApiKey.options.userId');
  const userId = options.userId;
  assertStringArray(options.scopes, 'createApiKey.options.scopes');
  const scopes = options.scopes;
  _assertScopes(scopes, 'createApiKey.options.scopes');
  assertStore(options.store, 'createApiKey.options.store', STORE_METHODS);
  assertOptionalString(options.name, 'createApiKey.options.name');
  assertOptionalString(options.environment, 'createApiKey.options.environment');
  if (!isUndefined(options.metadata) && !isObject(options.metadata)) {
    throw invalidArgument('createApiKey.options.metadata must be a plain object when provided');
  }
  const peppers = _normalizePeppers(options.peppers, 'createApiKey.options.peppers');
  const now = _now(options.now);
  let expiresAt;
  if (!isUndefined(options.expiresIn)) {
    expiresAt = now + parseDuration(options.expiresIn, 'createApiKey.options.expiresIn');
  }

  const newestPepper = peppers && peppers.length > 0 ? peppers[0] : null;
  const { key, id, hash } = mint(prefix, newestPepper);

  /** @type {ApiKeyRecord} */
  const record = {
    id,
    hash,
    prefix,
    userId,
    scopes: [...scopes],
    createdAt: now,
  };
  if (!isUndefined(options.name)) {
    record.name = options.name;
  }
  if (!isUndefined(options.environment)) {
    record.environment = options.environment;
  }
  if (!isUndefined(options.metadata)) {
    record.metadata = { ...options.metadata };
  }
  if (!isUndefined(expiresAt)) {
    record.expiresAt = expiresAt;
  }
  if (peppers) {
    record.pepperVersion = 0;
  }

  await callStore('createApiKey.store.put', () => options.store.put(record));
  return { key, id, record };
}

/**
 * Verify a raw API key. Returns `{ valid: true, ... }` on success, or
 * `{ valid: false, reason }` on any expected failure. Never throws on
 * a bad key — a wrong or stale key is a normal auth outcome.
 *
 * On success, callers get the stored `userId` / `scopes` / `metadata`
 * and can pass them straight to their app's auth context.
 * `needsRehash: true` in the success result signals the secret matched
 * an older pepper, or the unpeppered hash of a key minted before peppers
 * were turned on — call `rehashApiKey(rawKey, options)` to silently
 * migrate storage to the newest pepper on the next natural chance.
 *
 * @param {string} rawKey
 * @param {VerifyApiKeyOptions} options
 * @returns {Promise<VerifyApiKeyResult>}
 */
export async function verifyApiKey(rawKey, options) {
  if (!isObject(options)) {
    throw invalidArgument('verifyApiKey.options must be an object');
  }
  assertStore(options.store, 'verifyApiKey.options.store', STORE_METHODS);
  const peppers = _normalizePeppers(options.peppers, 'verifyApiKey.options.peppers');
  const requiredScopes = options.requiredScopes;
  if (!isUndefined(requiredScopes) && !_isStringArray(requiredScopes)) {
    throw invalidArgument('verifyApiKey.options.requiredScopes must be a string[] when provided');
  }
  if (!isUndefined(options.expectedPrefix)) {
    assertPrefix(/** @type {string} */ (options.expectedPrefix), 'verifyApiKey.options.expectedPrefix', invalidPrefix);
  }
  const lastUsedThrottleMs = options.lastUsedThrottleMs ?? DEFAULT_LAST_USED_THROTTLE_MS;
  if (!(isInteger(lastUsedThrottleMs) && lastUsedThrottleMs >= 0)) {
    throw invalidArgument('verifyApiKey.options.lastUsedThrottleMs must be a non-negative integer');
  }

  const parsed = parseKey(rawKey);
  if (!parsed) {
    return { valid: false, reason: 'malformed' };
  }
  if (!isUndefined(options.expectedPrefix) && parsed.prefix !== options.expectedPrefix) {
    return { valid: false, reason: 'prefix_mismatch' };
  }

  let record;
  try {
    record = await options.store.getById(parsed.id);
  } catch {
    return { valid: false, reason: 'store_unavailable' };
  }
  if (!record) {
    return { valid: false, reason: 'not_found' };
  }
  if (parsed.prefix !== record.prefix) {
    // Someone submitted a key whose id belongs to a different prefix —
    // treat as bad, not merely 'prefix_mismatch', because the id half
    // was correct: the attacker guessed the id and swapped the prefix.
    return { valid: false, reason: 'prefix_mismatch' };
  }
  // The secret is checked before lifecycle state: the id is not secret (it
  // is in every masked key), so answering 'revoked' / 'expired' first
  // would tell anyone holding an id the key's status without its secret.
  const match = _matchSecret(parsed.secret, record, peppers);
  if (!match.matched) {
    return { valid: false, reason: 'bad_secret' };
  }
  const now = _now(options.now);
  if (record.revokedAt) {
    return { valid: false, reason: 'revoked' };
  }
  if (record.expiresAt && record.expiresAt <= now) {
    return { valid: false, reason: 'expired' };
  }
  if (isArray(requiredScopes) && requiredScopes.length > 0 && !hasAll(record.scopes, requiredScopes)) {
    return { valid: false, reason: 'missing_scope' };
  }
  if (options.updateLastUsed === true && now - (record.lastUsedAt ?? -Infinity) >= lastUsedThrottleMs) {
    // Failure to bump lastUsedAt must not fail the verify itself. Await it
    // so callers can wait for consistency if they want.
    try {
      if (isFunction(options.store.touch)) {
        await options.store.touch(parsed.id, now);
      } else {
        await options.store.update(parsed.id, { lastUsedAt: now });
      }
    } catch {
      // Ignore — lastUsedAt is telemetry, not correctness.
    }
  }

  /** @type {Extract<VerifyApiKeyResult, { valid: true }>} */
  const result = {
    valid: true,
    id: record.id,
    userId: record.userId,
    scopes: /** @type {string[]} */ (Object.freeze([...record.scopes])),
    prefix: record.prefix,
  };
  if (record.name) {
    result.name = record.name;
  }
  if (record.environment) {
    result.environment = record.environment;
  }
  if (record.metadata) {
    result.metadata = record.metadata;
  }
  if (match.needsRehash) {
    result.needsRehash = true;
  }
  return result;
}

/**
 * Revoke an API key by id or by the raw wire key. Returns `true` if
 * a record was actually revoked, `false` if the id was unknown or
 * the record was already revoked.
 *
 * @param {string} keyOrId    Either the raw wire key or its id half.
 * @param {{ store: ApiKeyStore, reason?: string }} options
 * @returns {Promise<boolean>}
 */
export async function revokeApiKey(keyOrId, options) {
  if (!isObject(options)) {
    throw invalidArgument('revokeApiKey.options must be an object');
  }
  assertStore(options.store, 'revokeApiKey.options.store', STORE_METHODS);
  const id = _asId(keyOrId);
  if (!id) {
    return false;
  }
  return callStore('revokeApiKey.store.revoke', () => options.store.revoke(id, options.reason));
}

/**
 * Revoke every non-revoked key belonging to `userId`. Useful on
 * password reset, account termination, etc. Returns the number of
 * records actually revoked.
 *
 * @param {string} userId
 * @param {{ store: ApiKeyStore, reason?: string }} options
 * @returns {Promise<number>}
 */
export async function revokeAllForUser(userId, options) {
  if (!isObject(options)) {
    throw invalidArgument('revokeAllForUser.options must be an object');
  }
  assertStore(options.store, 'revokeAllForUser.options.store', STORE_METHODS);
  assertNonEmptyString(userId, 'revokeAllForUser.userId');
  return callStore('revokeAllForUser.store.revokeAllForUser', () =>
    options.store.revokeAllForUser(userId, options.reason),
  );
}

/**
 * A row of {@link listApiKeys}: the stored record, without its storage
 * `hash` unless `includeHash: true` was passed.
 *
 * @typedef {Omit<ApiKeyRecord, 'hash'> & { hash?: string }} ApiKeyListEntry
 */

/**
 * List every key belonging to `userId` — for a "manage API keys" UI.
 * The storage `hash` is left out of every row unless `includeHash: true`
 * (a migration or export job); only the plaintext `id` is safe to display.
 * Returns most-recently-used first (falling back to createdAt) so active
 * keys float to the top.
 *
 * @param {string} userId
 * @param {{ store: ApiKeyStore, includeHash?: boolean }} options
 * @returns {Promise<ApiKeyListEntry[]>}
 */
export async function listApiKeys(userId, options) {
  if (!isObject(options)) {
    throw invalidArgument('listApiKeys.options must be an object');
  }
  assertStore(options.store, 'listApiKeys.options.store', STORE_METHODS);
  assertNonEmptyString(userId, 'listApiKeys.userId');
  const rows = await callStore('listApiKeys.store.listByUser', () => options.store.listByUser(userId));
  if (!isArray(rows)) {
    return [];
  }
  const sorted = rows.slice().sort((a, b) => (b.lastUsedAt ?? b.createdAt) - (a.lastUsedAt ?? a.createdAt));
  if (options.includeHash === true) {
    return sorted;
  }
  return sorted.map(({ hash: _hash, ...row }) => row);
}

/**
 * Migrate the storage hash of an existing key to the newest pepper.
 * Requires the raw wire key (the plaintext secret is the input to the
 * new HMAC). Called opportunistically when `verifyApiKey` reports
 * `needsRehash: true`.
 *
 * @param {string} rawKey
 * @param {{ store: ApiKeyStore, peppers: (Buffer | Uint8Array | string)[] }} options
 * @returns {Promise<boolean>}
 */
export async function rehashApiKey(rawKey, options) {
  if (!isObject(options)) {
    throw invalidArgument('rehashApiKey.options must be an object');
  }
  assertStore(options.store, 'rehashApiKey.options.store', STORE_METHODS);
  const peppers = _normalizePeppers(options.peppers, 'rehashApiKey.options.peppers');
  if (!peppers || peppers.length === 0) {
    throw invalidArgument('rehashApiKey.options.peppers must be a non-empty array');
  }
  const parsed = parseKey(rawKey);
  if (!parsed) {
    return false;
  }
  // Prove the caller holds the real secret before replacing its hash —
  // otherwise anyone who knows a key id (it is in every masked key) could
  // overwrite that key's hash with one for a secret of their choosing.
  const record = await callStore('rehashApiKey.store.getById', () => options.store.getById(parsed.id));
  if (!record) {
    return false;
  }
  if (!_matchSecret(parsed.secret, record, peppers).matched) {
    return false;
  }
  const { candidateHashes } = candidateHashesFor(parsed.secret, [peppers[0]]);
  const newHash = candidateHashes[0];
  const updated = await callStore('rehashApiKey.store.update', () =>
    options.store.update(parsed.id, { hash: newHash, pepperVersion: 0 }),
  );
  return Boolean(updated);
}

// ---------------------------------------------------------------------
// internals

/**
 * Compare a secret against a record's storage hash. Peppers are tried
 * newest-first; a match on an older one means the hash should migrate. A
 * record with no `pepperVersion` was minted before peppers were turned on,
 * so its unpeppered hash is tried too — otherwise adding a pepper would lock
 * out every existing key — and a match there also asks for a rehash.
 *
 * @param {string} secret
 * @param {ApiKeyRecord} record
 * @param {Buffer[] | null} peppers
 * @returns {{ matched: boolean, needsRehash: boolean }}
 */
function _matchSecret(secret, record, peppers) {
  const { candidateHashes } = candidateHashesFor(secret, peppers);
  const index = candidateHashes.findIndex(candidate => hashesMatch(candidate, record.hash));
  if (index !== -1) {
    // Peppers rotate newest-first; a non-zero index is an older pepper.
    return { matched: true, needsRehash: peppers !== null && index > 0 };
  }
  if (peppers !== null && isUndefined(record.pepperVersion)) {
    const [plain] = candidateHashesFor(secret, null).candidateHashes;
    if (plain !== undefined && hashesMatch(plain, record.hash)) {
      return { matched: true, needsRehash: true };
    }
  }
  return { matched: false, needsRehash: false };
}

/**
 * @param {string[]} scopes
 * @param {string} name
 */
function _assertScopes(scopes, name) {
  if (scopes.length > MAX_SCOPES) {
    throw invalidArgument(`${name} must hold at most ${MAX_SCOPES} scopes; got ${scopes.length}`);
  }
  for (let i = 0; i < scopes.length; i++) {
    if (!SCOPE_RE.test(scopes[i])) {
      throw invalidArgument(
        `${name}[${i}] must be 1-128 characters of letters, digits and _ . * : / - ; got ${JSON.stringify(scopes[i].slice(0, 32))}`,
      );
    }
  }
}

function _now(/** @type {number | undefined} */ override) {
  return isNumber(override) ? override : Date.now();
}

function _asId(/** @type {any} */ keyOrId) {
  if (!isString(keyOrId)) {
    return null;
  }
  // If it looks like a full wire key, extract the id half; otherwise
  // treat the string itself as an id.
  const parsed = parseKey(keyOrId);
  return parsed ? parsed.id : keyOrId;
}

function _isStringArray(/** @type {unknown} */ v) {
  if (!isArray(v)) {
    return false;
  }
  for (const item of v) {
    if (!isString(item)) {
      return false;
    }
  }
  return true;
}

// Normalised peppers per caller array. Applications pass the same array on
// every verify, so the validation and Buffer copies run once; the entry
// keeps the elements it was built from and is rebuilt if any has changed.
/** @type {WeakMap<unknown[], { items: unknown[], out: Buffer[] }>} */
const pepperCache = new WeakMap();

function _normalizePeppers(/** @type {unknown} */ input, /** @type {string} */ name) {
  if (isUndefined(input)) {
    return null;
  }
  if (!isArray(input) || input.length === 0) {
    throw new ApiKeyError(ErrorCode.INVALID_PEPPER, `${name} must be a non-empty array when provided (newest first)`);
  }
  const cached = pepperCache.get(input);
  if (cached && cached.items.length === input.length && cached.items.every((item, i) => item === input[i])) {
    return cached.out;
  }
  const out = _buildPeppers(input, name);
  pepperCache.set(input, { items: [...input], out });
  return out;
}

function _buildPeppers(/** @type {unknown[]} */ input, /** @type {string} */ name) {
  const out = [];
  for (let i = 0; i < input.length; i++) {
    const p = input[i];
    const buf = isString(p) ? Buffer.from(p, 'utf8') : isBytes(p) ? (isBuffer(p) ? p : Buffer.from(p)) : null;
    if (!buf) {
      throw new ApiKeyError(ErrorCode.INVALID_PEPPER, `${name}[${i}] must be a string / Buffer / Uint8Array`);
    }
    if (buf.length < MIN_PEPPER_BYTES) {
      throw new ApiKeyError(
        ErrorCode.INVALID_PEPPER,
        `${name}[${i}] must be at least ${MIN_PEPPER_BYTES} bytes; got ${buf.length}`,
      );
    }
    out.push(buf);
  }
  return out;
}

/**
 * Alias of {@link mask}.
 *
 * @deprecated Use mask. Removed in the next major.
 * @type {(key: string) => string}
 */
export const maskApiKey = mask;
