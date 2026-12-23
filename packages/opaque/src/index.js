/**
 * Opaque reference tokens — a random, unstructured token that carries
 * no payload of its own. The only way to learn anything about it is to
 * look it up in the store `create` wrote it to. Ships RFC 7662
 * (introspection) and RFC 7009 (revocation) HTTP handlers on top.
 */

import { hash } from '@exortek/crypto';
import { isNonEmptyString, isFunction, isFiniteNumber } from '@exortek/shared/predicates';
import { generate } from './token.js';
import { OpaqueError, ErrorCode } from './errors.js';
import { assertObject, assertNonEmptyString, invalidArgument, parseDuration } from './internal/guards.js';
import { callStore } from './internal/store-call.js';

export { generate } from './token.js';

/**
 * @typedef {object} OpaqueStore
 * @property {(key: string, value: Record<string, unknown>, options?: { expiresIn?: string | number }) => Promise<void>} set
 * @property {(key: string) => Promise<Record<string, unknown> | null>} get
 *   Must return `null` once the entry's TTL has passed — expiry is the
 *   store's responsibility, not this package's.
 * @property {(key: string) => Promise<boolean>} delete
 */

/** @typedef {'sha256' | 'sha384' | 'sha512'} HashAlgorithm */

// The digests a stored token hash may use. md5 and sha1 are refused: tokens
// carry enough entropy that they would not be exploitable here, but a
// credential store should not carry broken digests at all.
const HASH_ALGORITHMS = new Set(['sha256', 'sha384', 'sha512']);

/**
 * @param {unknown} hashAlgo
 * @param {string} name
 * @returns {HashAlgorithm}
 */
function assertHashAlgo(hashAlgo, name) {
  if (!HASH_ALGORITHMS.has(/** @type {any} */ (hashAlgo))) {
    throw invalidArgument(`${name} must be one of 'sha256', 'sha384', 'sha512'; got ${JSON.stringify(hashAlgo)}`);
  }
  return /** @type {HashAlgorithm} */ (hashAlgo);
}

/**
 * @typedef {import('./token.js').GenerateOptions & {
 *   store: OpaqueStore,
 *   expiresIn: string | number | null,   // REQUIRED — a duration, or null for a deliberately non-expiring token
 *   metadata?: Record<string, unknown>,
 *   hashAlgo?: HashAlgorithm,
 *   now?: number,
 * }} CreateOptions
 */

// Reserved record fields: the absolute expiry and the issue time (ms since
// epoch). Both are stripped from the metadata `verify` returns.
const EXP_FIELD = '_exp';
const IAT_FIELD = '_iat';
const RESERVED_FIELDS = [EXP_FIELD, IAT_FIELD];

// No token `create` mints is longer. A longer string cannot be one of ours,
// so it is answered without hashing it or asking the store.
const MAX_TOKEN_LENGTH = 512;

/**
 * The clock to judge expiry by: `Date.now()`, or the caller's override. A
 * `NaN` or a string would turn the expiry arithmetic into a comparison that
 * is never true, so anything but a finite number is refused.
 *
 * @param {unknown} now
 * @param {string} name
 * @returns {number}
 */
function clock(now, name) {
  if (now === undefined) {
    return Date.now();
  }
  if (!isFiniteNumber(now)) {
    throw invalidArgument(`${name} must be a finite number of milliseconds`);
  }
  return now;
}

/**
 * @param {string} token
 * @param {HashAlgorithm} hashAlgo
 */
function hashToken(token, hashAlgo) {
  return /** @type {string} */ (hash(token, { hash: hashAlgo }));
}

/**
 * Mint a new opaque token and persist its metadata under the token's
 * hash. The wire token is returned once — only its hash lives in the
 * store, mirroring how a leaked DB row can't be turned back into a
 * usable token.
 *
 * @param {CreateOptions} options
 * @returns {Promise<{ token: string, hash: string, expiresAt?: Date }>}
 */
export async function create(options) {
  assertObject(options, 'create.options');
  const { store, expiresIn, metadata, hashAlgo = 'sha256', now: nowOption, ...tokenOptions } = options;
  assertObject(store, 'create.options.store');
  assertHashAlgo(hashAlgo, 'create.options.hashAlgo');
  const now = clock(nowOption, 'create.options.now');
  // A credential that never expires should be a decision, not an omission.
  if (expiresIn === undefined) {
    throw invalidArgument(
      "create.options.expiresIn is required — pass a duration ('30d', 3600000) or null for a token that never expires",
    );
  }

  const token = generate(tokenOptions);
  if (token.length > MAX_TOKEN_LENGTH) {
    throw invalidArgument(
      `create: the token is ${token.length} characters, above the ${MAX_TOKEN_LENGTH} that verify accepts — shorten the prefix, version or type`,
    );
  }
  const hashedToken = hashToken(token, hashAlgo);
  // Parse once — stores also accept a number, so a single ms value keeps
  // the returned expiresAt and the store's TTL calculation in lockstep.
  const expiresMs = expiresIn !== null ? parseDuration(expiresIn, 'create.options.expiresIn') : undefined;
  const expiresAt = expiresMs !== undefined ? new Date(now + expiresMs) : undefined;

  if (metadata !== undefined) {
    assertObject(metadata, 'create.options.metadata');
    for (const field of RESERVED_FIELDS) {
      if (Object.hasOwn(metadata, field)) {
        throw invalidArgument(`create.options.metadata may not use the reserved key "${field}"`);
      }
    }
  }
  // The expiry rides inside the record so `verify` enforces it even when the
  // store never drops the entry (a custom store that ignores `expiresIn`).
  // The issue time is kept for the introspection reply's `iat`.
  /** @type {Record<string, unknown>} */
  const record = { ...metadata, [IAT_FIELD]: now };
  if (expiresMs !== undefined) {
    record[EXP_FIELD] = now + expiresMs;
  }
  await callStore('create.store.set', () => store.set(hashedToken, record, { expiresIn: expiresMs }));

  return { token, hash: hashedToken, expiresAt };
}

/**
 * @typedef {object} VerifyOptions
 * @property {OpaqueStore} store
 * @property {HashAlgorithm} [hashAlgo='sha256']
 * @property {number} [now]   Override `Date.now()` for testing; a finite number of milliseconds.
 */

/**
 * Look up a token by its hash. Never throws for a bad/expired/unknown
 * token — that's a normal outcome, not a programmer error — nor for a store
 * that fails, which is `reason: 'store_unavailable'`.
 *
 * @param {string} token
 * @param {VerifyOptions} options
 * @returns {Promise<{ valid: true, metadata: Record<string, unknown> } | { valid: false, reason: 'not_found' | 'store_unavailable' }>}
 */
export async function verify(token, options) {
  try {
    const result = await lookup(token, options);
    return result.valid ? { valid: true, metadata: result.metadata } : result;
  } catch (err) {
    if (err instanceof OpaqueError && (err.code === ErrorCode.STORE_ERROR || err.code === ErrorCode.STORE_FULL)) {
      return { valid: false, reason: 'store_unavailable' };
    }
    throw err;
  }
}

// `verify` without the outage-to-reason mapping, so the introspection handler
// can still hand the error to `onError`. A valid result also carries the
// record's expiry and issue time (ms), when it has them.
/**
 * @param {string} token
 * @param {VerifyOptions} options
 * @returns {Promise<{ valid: true, metadata: Record<string, unknown>, expiresAt?: number, issuedAt?: number } | { valid: false, reason: 'not_found' }>}
 */
async function lookup(token, options) {
  assertNonEmptyString(token, 'verify.token');
  assertObject(options, 'verify.options');
  const { store, hashAlgo = 'sha256' } = options;
  assertObject(store, 'verify.options.store');
  assertHashAlgo(hashAlgo, 'verify.options.hashAlgo');
  const now = clock(options.now, 'verify.options.now');
  if (token.length > MAX_TOKEN_LENGTH) {
    return { valid: false, reason: 'not_found' };
  }

  const hashedToken = hashToken(token, hashAlgo);
  const record = await callStore('verify.store.get', () => store.get(hashedToken));
  if (record === null || record === undefined) {
    return { valid: false, reason: 'not_found' };
  }
  const { [EXP_FIELD]: exp, [IAT_FIELD]: iat, ...metadata } = record;
  // A record without `_exp` never expires; one whose `_exp` is not a number
  // (a `NaN` serialised as `null`, a concatenated string) is treated as
  // expired rather than as never-expiring.
  if (exp !== undefined && !(isFiniteNumber(exp) && exp > now)) {
    // Same outcome as unknown/revoked: expiry must not be a distinguishable state.
    return { valid: false, reason: 'not_found' };
  }
  return {
    valid: true,
    metadata,
    ...(exp !== undefined && { expiresAt: /** @type {number} */ (exp) }),
    ...(isFiniteNumber(iat) && { issuedAt: iat }),
  };
}

/**
 * Delete a token's store entry — it fails every subsequent `verify`.
 * Idempotent: revoking twice, or a token that never existed, both
 * just return `false`.
 *
 * @param {string} token
 * @param {VerifyOptions} options
 * @returns {Promise<boolean>}
 */
export async function revoke(token, options) {
  assertNonEmptyString(token, 'revoke.token');
  assertObject(options, 'revoke.options');
  const { store, hashAlgo = 'sha256' } = options;
  assertObject(store, 'revoke.options.store');
  assertHashAlgo(hashAlgo, 'revoke.options.hashAlgo');
  if (token.length > MAX_TOKEN_LENGTH) {
    return false;
  }

  const hashedToken = hashToken(token, hashAlgo);
  return callStore('revoke.store.delete', () => store.delete(hashedToken));
}

/**
 * Log-safe representation — first 4 / last 4 characters, everything
 * else replaced with an ellipsis.
 *
 * @param {string} token
 * @returns {string}
 */
export function mask(token) {
  assertNonEmptyString(token, 'mask.token');
  if (token.length <= 8) {
    return '*'.repeat(token.length);
  }
  return `${token.slice(0, 4)}…${token.slice(-4)}`;
}

/**
 * @typedef {object} HandlerResult
 * @property {number} status   HTTP status the caller should respond with.
 * @property {Record<string, unknown>} body  JSON body to serialize.
 * @property {Record<string, string>} headers  Response headers the
 *   caller should merge onto their response. Includes the RFC-mandated
 *   defaults (`Content-Type: application/json` on JSON responses,
 *   `Cache-Control: no-store`, `Pragma: no-cache` — RFC 6749 §5.1
 *   applied to sensitive token responses). The caller is free to add
 *   more (CORS, request-id, whatever) before writing them out.
 */

const JSON_HEADERS = Object.freeze({
  'Content-Type': 'application/json',
  'Cache-Control': 'no-store',
  Pragma: 'no-cache',
});

/**
 * @typedef {object} HandlerOptions
 * @property {OpaqueStore} store
 * @property {HashAlgorithm} [hashAlgo='sha256']
 * @property {string} [tokenField='token']  Field read from the parsed request body.
 * @property {(err: unknown) => void} [onError]  Called with the `OpaqueError` if
 *   `store.get`/`store.delete` fails. The handler still returns the no-oracle default so the endpoint
 *   never leaks store-health signals — this hook exists so the app can still
 *   log the failure.
 * @property {(req: any) => boolean | Promise<boolean>} [authorize]  Authenticates the CALLER of the
 *   endpoint (RFC 7662 §2.1). Required by `introspectionHandler`; optional for `revocationHandler`.
 */

/**
 * RFC 7662 §2.2 token introspection. Returns a `{ status, body }` pair
 * the caller writes to their framework's response however they want —
 * add CORS headers, wrap in an envelope, whatever. The status is always
 * `200`, and `body.active` is `false` for a missing/malformed/unknown/
 * revoked token, so the caller can't distinguish "invalid" from "doesn't
 * exist" by status code alone (RFC 7662 §2.2 anti-oracle guidance).
 *
 * `req.body` must already be parsed (Express `json()` middleware,
 * Fastify's built-in JSON parsing).
 *
 * @param {HandlerOptions} options
 * @returns {(req: any) => Promise<HandlerResult>}
 */
export function introspectionHandler(options) {
  assertObject(options, 'introspectionHandler.options');
  const { store, hashAlgo = 'sha256', tokenField = 'token', onError, authorize } = options;
  assertObject(store, 'introspectionHandler.options.store');
  assertHashAlgo(hashAlgo, 'introspectionHandler.options.hashAlgo');
  // RFC 7662 §2.1: the endpoint MUST require caller authorization, or it is
  // an open oracle — anyone holding a token reads its metadata back.
  if (!isFunction(authorize)) {
    throw invalidArgument(
      'introspectionHandler.options.authorize is required — authenticate the calling resource server',
    );
  }

  return async function introspection(req) {
    if ((await authorize(req)) !== true) {
      return { status: 401, body: { error: 'invalid_client' }, headers: { ...JSON_HEADERS } };
    }
    const token = req?.body?.[tokenField];
    if (!isNonEmptyString(token)) {
      return { status: 200, body: { active: false }, headers: { ...JSON_HEADERS } };
    }
    try {
      const result = await lookup(token, { store, hashAlgo });
      // RFC 7662 §2.2: `exp` and `iat` in seconds, from the record itself, so
      // a resource server can cache the answer no longer than the token lives.
      const body = result.valid
        ? {
            ...result.metadata,
            ...(result.expiresAt !== undefined && { exp: Math.floor(result.expiresAt / 1000) }),
            ...(result.issuedAt !== undefined && { iat: Math.floor(result.issuedAt / 1000) }),
            active: true,
          }
        : { active: false };
      return { status: 200, body, headers: { ...JSON_HEADERS } };
    } catch (err) {
      // Preserve the no-oracle contract even under store failure — a
      // 500 with a stack page would tell the caller the store is reachable
      // and betray which endpoint hit the DB.
      if (isFunction(onError)) {
        onError(err);
      }
      return { status: 200, body: { active: false }, headers: { ...JSON_HEADERS } };
    }
  };
}

/**
 * RFC 7009 §2.2 token revocation. Always returns
 * `{ status: 200, body: {} }` — for a successful revoke, an unknown
 * token, or a missing token field — so the endpoint can't be used to
 * probe token validity. RFC 7009 §2.2 is explicit: "invalid tokens
 * do not cause an error response since the client cannot handle such
 * an error in a reasonable way."
 *
 * @param {HandlerOptions} options
 * @returns {(req: any) => Promise<HandlerResult>}
 */
export function revocationHandler(options) {
  assertObject(options, 'revocationHandler.options');
  const { store, hashAlgo = 'sha256', tokenField = 'token', onError, authorize } = options;
  assertObject(store, 'revocationHandler.options.store');
  assertHashAlgo(hashAlgo, 'revocationHandler.options.hashAlgo');

  return async function revocation(req) {
    // Optional: revoking a token you hold is harmless self-service, but a
    // deployment may still restrict the endpoint to authenticated clients.
    if (isFunction(authorize) && (await authorize(req)) !== true) {
      return { status: 401, body: { error: 'invalid_client' }, headers: { ...JSON_HEADERS } };
    }
    const token = req?.body?.[tokenField];
    try {
      if (isNonEmptyString(token)) {
        await revoke(token, { store, hashAlgo });
      }
    } catch (err) {
      if (isFunction(onError)) {
        onError(err);
      }
    }
    return { status: 200, body: {}, headers: { ...JSON_HEADERS } };
  };
}

export { OpaqueError, ErrorCode };
