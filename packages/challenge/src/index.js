/**
 * `@exortek/challenge` — signed, single-use challenge tokens for
 * multi-step auth flows.
 *
 * A challenge is a small, HMAC-signed envelope that carries context
 * across a redirect or a follow-up request without a server-side
 * session: who is being challenged (`userId`), how they proved
 * themselves so far (`method`), what step of the flow they've cleared
 * (`step`), and any bespoke metadata the caller needs on the other
 * side. The token is stateless by default; single-use enforcement and
 * revocation are opt-in via a store the caller supplies.
 *
 * See the README for the full API and worked examples.
 */

import { isStoreFull } from '@exortek/shared/bounded-map';
import { readIncrCount } from '@exortek/shared/incr-count';
import { isNumber, isObject, isString, isUndefined } from '@exortek/shared/predicates';

import {
  coerceSecrets,
  invalidArgument,
  assertOptionalString,
  assertOptionalNonEmptyString,
  assertStore,
  parseDuration,
} from './internal/guards.js';
import { canonicalIp } from './internal/ip.js';
import { ChallengeError, ErrorCode } from './errors.js';
import { DEFAULT_PREFIX, assertPrefix, decodeVersioned, newJti, signVersioned } from './token.js';

export { ChallengeError, ErrorCode } from './errors.js';
export { DEFAULT_PREFIX } from './token.js';

/** Makes `assertPrefix` throw `INVALID_PREFIX` rather than the generic `INVALID_ARGUMENT`. */
const invalidPrefix = (/** @type {string} */ msg) => new ChallengeError(ErrorCode.INVALID_PREFIX, msg);

/**
 * @typedef {'totp' | 'hotp' | 'email_otp' | 'sms_otp' | 'backup_code'
 *   | 'passkey' | 'magic_link' | 'password' | 'webauthn' | 'oauth' | 'oidc'
 *   | string} ChallengeMethod
 */

/**
 * @typedef {object} IncrStore
 * @property {(key: string, ttlMs: number) => Promise<{ count: number, expiresAt?: number }>} incr
 *   Atomic increment-with-expiry. First call for a fresh key returns
 *   `{ count: 1 }` and arms a TTL of `ttlMs`; subsequent calls before
 *   expiry return the incremented count. Used as compare-and-set for
 *   single-use enforcement: `verifyChallenge` reads `count > 1` as
 *   "already consumed". A reply
 *   that is not `{ count: <positive integer> }` makes the verify fail with
 *   `store_unavailable`.
 */

/**
 * @typedef {object} ChallengePayload
 * @property {string} jti
 * @property {number} iat
 * @property {number} exp
 * @property {string} [userId]
 * @property {ChallengeMethod} [method]
 * @property {string} [step]
 * @property {string} [nextStep]
 * @property {string} [ip]                      Only set when `ipBinding: true`.
 * @property {string} [ua]                      Only set when `ua` supplied. Checked by `expectedUa`.
 * @property {Record<string, unknown>} [meta]
 * @property {1} [su]                          Set when the token is single-use.
 */

/**
 * @typedef {object} CreateChallengeOptions
 * @property {string | Buffer | Uint8Array | (string | Buffer | Uint8Array)[]} secret
 *   HMAC-SHA256 secret. **Must be at least 32 raw bytes.** Tokens are signed
 *   with a sub-key derived from it, never with the secret itself. A string is
 *   interpreted as UTF-8 — for a hex or base64 secret, decode to
 *   Buffer first. May be a list `[newest, …older]` for rotation: the
 *   first entry signs.
 * @property {string} [userId]
 * @property {ChallengeMethod} [method]
 * @property {string} [step]
 * @property {string} [nextStep]
 * @property {string} [ip]
 * @property {string} [ua]
 * @property {Record<string, unknown>} [metadata]
 * @property {string | number} expiresIn        Duration string (`'5m'`) or ms integer.
 * @property {boolean} [singleUse=false]
 *   When true, the token must be verified with `consume: true` (else
 *   `consume_required`), so it can only be verified once — subsequent
 *   verifies fail with `reason: 'replay'`. Requires `store` to be
 *   supplied.
 * @property {IncrStore} [store]
 *   Any object exposing `incr(key, ttlMs) → { count }`. Compatible with
 *   `@exortek/security`'s rate-limit stores; also easy to wrap Redis.
 * @property {boolean} [ipBinding=false]
 *   When true, the caller-supplied `ip` is stamped into the payload and
 *   `verifyChallenge` will reject a request whose `ip` differs.
 * @property {string} [prefix='chall_v2']
 *   Wire-format prefix. Defaults to `'chall_v2'` — the value shipped
 *   with this package; `'chall_v1'` is treated as the default. Callers can
 *   override to brand the token family (e.g. `'server_challenge'`,
 *   `'myapp_v1'`); must match `/^[A-Za-z0-9_-]{1,32}$/`. The same prefix
 *   must be passed at verify time or verification returns
 *   `reason: 'malformed'`.
 * @property {number} [now]                     Override `Date.now()` for testing.
 */

/**
 * @typedef {object} VerifyChallengeOptions
 * @property {string | Buffer | Uint8Array | (string | Buffer | Uint8Array)[]} secret
 *   The secret, or a list `[newest, …older]`: a token signed with any
 *   entry verifies.
 * @property {boolean} [consume=false]
 *   This verify spends the token: the token's `jti` is marked in `store`,
 *   and any later verify with `consume: true` fails with `replay`. Applies
 *   to every token, whether or not it was minted with `singleUse`.
 *   Requires `store` (typically the same one used at create time). A
 *   `singleUse` token verified without `consume` fails with
 *   `consume_required`.
 * @property {IncrStore} [store]
 * @property {string} [expectedUserId]
 * @property {ChallengeMethod} [expectedMethod]
 * @property {string} [expectedStep]
 * @property {string} [expectedNextStep]
 * @property {string} [expectedUa]
 *   The current request's User-Agent. When set, the token must carry the
 *   same `ua` (passed as `ua` to `createChallenge`), else `ua_mismatch`. A
 *   token minted without `ua` fails too.
 * @property {string} [ip]
 *   The current request's IP. Required to verify a token that was
 *   created with `ipBinding: true`; ignored otherwise. Both addresses are
 *   compared in canonical form: `::1` equals `0:0:0:0:0:0:0:1`, and
 *   `::ffff:192.0.2.7` equals `192.0.2.7`. A value that is not an IP
 *   address is compared as given.
 * @property {string} [prefix='chall_v2']
 *   Wire-format prefix. Must match the value passed to
 *   `createChallenge` — a token minted with a different prefix will
 *   fail with `reason: 'malformed'`. With the default, both `chall_v2`
 *   tokens and `chall_v1` tokens issued by earlier versions verify.
 * @property {number} [now]                     Override `Date.now()` for testing.
 */

/**
 * @typedef {'malformed' | 'bad_signature' | 'expired' | 'not_yet_valid'
 *   | 'user_mismatch' | 'method_mismatch' | 'step_mismatch'
 *   | 'next_step_mismatch' | 'ua_mismatch' | 'ip_mismatch' | 'ip_missing' | 'replay' | 'consume_required'
 *   | 'store_full' | 'store_unavailable'} VerifyFailureReason
 */

/**
 * @typedef {{ valid: true, payload: ChallengePayload }
 *   | { valid: false, reason: VerifyFailureReason }} VerifyChallengeResult
 */

/**
 * Create a signed challenge token.
 *
 *   const token = await createChallenge({
 *     secret: process.env.CHALLENGE_SECRET,
 *     userId: 'usr_123',
 *     method: 'totp',
 *     step: 'mfa_verified',
 *     nextStep: 'login',
 *     expiresIn: '5m',
 *     singleUse: true,
 *     store,
 *   })
 *
 * @param {CreateChallengeOptions} options
 * @returns {Promise<string>}
 */
export async function createChallenge(options) {
  if (!isObject(options)) {
    throw invalidArgument('createChallenge.options must be an object');
  }
  const [secret] = coerceSecrets(options.secret, 'createChallenge.options.secret');
  const ttlMs = parseDuration(options.expiresIn, 'createChallenge.options.expiresIn');
  const prefix = isUndefined(options.prefix)
    ? DEFAULT_PREFIX
    : assertPrefix(/** @type {string} */ (options.prefix), 'createChallenge.options.prefix', invalidPrefix);
  // Empty strings are refused: an omitted field and an empty one must not look
  // alike, or `expectedUserId: ''` could never match a token issued for ''.
  assertOptionalNonEmptyString(options.userId, 'createChallenge.options.userId');
  assertOptionalNonEmptyString(options.method, 'createChallenge.options.method');
  assertOptionalNonEmptyString(options.step, 'createChallenge.options.step');
  assertOptionalNonEmptyString(options.nextStep, 'createChallenge.options.nextStep');
  assertOptionalString(options.ua, 'createChallenge.options.ua');

  const singleUse = options.singleUse === true;
  const ipBinding = options.ipBinding === true;

  if (singleUse) {
    assertStore(options.store, 'createChallenge.options.store', ['incr'], {
      hint: 'required when singleUse: true; pass an object exposing incr(key, ttlMs) → { count }',
    });
  }
  if (ipBinding && !isString(options.ip)) {
    throw invalidArgument('createChallenge.options.ip must be a string when ipBinding: true');
  }
  if (!isUndefined(options.metadata) && !isObject(options.metadata)) {
    throw invalidArgument('createChallenge.options.metadata must be a plain object when provided');
  }

  const now = _now(options.now);
  const jti = newJti();

  /** @type {ChallengePayload} */
  const payload = {
    jti,
    iat: Math.floor(now / 1000),
    exp: Math.floor((now + ttlMs) / 1000),
  };
  if (options.userId) {
    payload.userId = options.userId;
  }
  if (options.method) {
    payload.method = options.method;
  }
  if (options.step) {
    payload.step = options.step;
  }
  if (options.nextStep) {
    payload.nextStep = options.nextStep;
  }
  if (ipBinding) {
    payload.ip = options.ip;
  }
  if (isString(options.ua)) {
    payload.ua = options.ua;
  }
  if (!isUndefined(options.metadata)) {
    payload.meta = options.metadata;
  }
  if (singleUse) {
    payload.su = 1;
  }

  return signVersioned(payload, secret, prefix);
}

/**
 * Verify a challenge token. Returns `{ valid: true, payload }` on
 * success or `{ valid: false, reason }` on any expected failure. Only
 * throws on programmer errors (bad options, missing secret).
 *
 *   const res = await verifyChallenge(token, {
 *     secret: process.env.CHALLENGE_SECRET,
 *     consume: true,
 *     store,
 *     expectedUserId: pendingUserId,
 *     expectedMethod: 'totp',
 *     ip: req.ip,
 *   })
 *   if (!res.valid) return reply.code(401).send({ error: res.reason })
 *
 * @param {string} token
 * @param {VerifyChallengeOptions} options
 * @returns {Promise<VerifyChallengeResult>}
 */
export async function verifyChallenge(token, options) {
  if (!isObject(options)) {
    throw invalidArgument('verifyChallenge.options must be an object');
  }
  const secrets = coerceSecrets(options.secret, 'verifyChallenge.options.secret');
  const consume = options.consume === true;
  if (consume) {
    assertStore(options.store, 'verifyChallenge.options.store', ['incr'], {
      hint: 'required when consume: true; pass the same store used at create time',
    });
  }
  const prefix = isUndefined(options.prefix)
    ? DEFAULT_PREFIX
    : assertPrefix(/** @type {string} */ (options.prefix), 'verifyChallenge.options.prefix', invalidPrefix);

  assertOptionalNonEmptyString(options.expectedUserId, 'verifyChallenge.options.expectedUserId');
  assertOptionalNonEmptyString(options.expectedMethod, 'verifyChallenge.options.expectedMethod');
  assertOptionalNonEmptyString(options.expectedStep, 'verifyChallenge.options.expectedStep');
  assertOptionalNonEmptyString(options.expectedNextStep, 'verifyChallenge.options.expectedNextStep');
  assertOptionalString(options.expectedUa, 'verifyChallenge.options.expectedUa');

  const parsed = decodeVersioned(token, secrets, prefix);
  if ('reason' in parsed) {
    return { valid: false, reason: parsed.reason };
  }
  const payload = /** @type {ChallengePayload & { su?: 1 }} */ (parsed.payload);
  const now = _now(options.now);
  const nowSec = Math.floor(now / 1000);

  if (!isNumber(payload.exp) || payload.exp <= nowSec) {
    return { valid: false, reason: 'expired' };
  }
  if (isNumber(payload.iat) && payload.iat > nowSec + 60) {
    // Small clock-skew tolerance (60s) — reject only if clearly future-dated.
    return { valid: false, reason: 'not_yet_valid' };
  }
  if (!isUndefined(options.expectedUserId) && payload.userId !== options.expectedUserId) {
    return { valid: false, reason: 'user_mismatch' };
  }
  if (!isUndefined(options.expectedMethod) && payload.method !== options.expectedMethod) {
    return { valid: false, reason: 'method_mismatch' };
  }
  if (!isUndefined(options.expectedStep) && payload.step !== options.expectedStep) {
    return { valid: false, reason: 'step_mismatch' };
  }
  if (!isUndefined(options.expectedNextStep) && payload.nextStep !== options.expectedNextStep) {
    return { valid: false, reason: 'next_step_mismatch' };
  }
  if (!isUndefined(options.expectedUa) && payload.ua !== options.expectedUa) {
    return { valid: false, reason: 'ua_mismatch' };
  }
  if (!isUndefined(payload.ip)) {
    if (!isString(options.ip)) {
      return { valid: false, reason: 'ip_missing' };
    }
    if (!isString(payload.ip) || canonicalIp(options.ip) !== canonicalIp(payload.ip)) {
      return { valid: false, reason: 'ip_mismatch' };
    }
  }
  // A single-use challenge verified without consuming it could be replayed
  // indefinitely — its single-use guarantee lives entirely in the store.
  if (payload.su === 1 && !consume) {
    return { valid: false, reason: 'consume_required' };
  }
  // `consume` spends the token whatever the issuer set: every token has a
  // `jti`, so the verifying side can enforce single use on its own.
  if (consume) {
    const ttlMs = Math.max(1, payload.exp * 1000 - now);
    let count;
    try {
      // Namespace lives in the store's own keyPrefix (redisStore defaults
      // to 'chall:'). verifyChallenge passes the raw jti so a store shared
      // with other purposes can prefix once — no double 'chall:chall:'.
      const res = await /** @type {NonNullable<typeof options.store>} */ (options.store).incr(payload.jti, ttlMs);
      // A reply that is not `{ count: <positive integer> }` means the store
      // does not keep the contract: it cannot vouch for the token.
      count = readIncrCount(res, 'verifyChallenge.options.store.incr', message => new Error(message));
    } catch (err) {
      // A full memory store refuses only the new marker; everything it
      // already holds keeps working. Report it apart from a store outage.
      return { valid: false, reason: isStoreFull(err) ? 'store_full' : 'store_unavailable' };
    }
    if (count !== 1) {
      return { valid: false, reason: 'replay' };
    }
  }
  // Strip internal fields so callers see only their own payload.
  const { su: _su, ...clean } = payload;
  return { valid: true, payload: clean };
}

/** @param {number} [override] */
function _now(override) {
  return isNumber(override) ? override : Date.now();
}
