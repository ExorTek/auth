/**
 * `@exortek/magic-link` — passwordless email-link auth.
 *
 * The package ships tokens; you ship emails. Wire the result of
 * `createMagicLink` into your mail driver (Sendgrid / Resend / SES /
 * SMTP — the choice stays yours) and expose `verifyMagicLink` behind
 * whatever `/auth/verify` route your app already has. See the README
 * for worked examples.
 */

import { timingSafeEqual } from '@exortek/shared/timing-safe';
import {
  isArray,
  isBoolean,
  isFunction,
  isInteger,
  isNumber,
  isObject,
  isString,
  isUndefined,
} from '@exortek/shared/predicates';

import { MagicLinkError, ErrorCode } from './errors.js';
import { coerceSecret, invalidArgument, assertNonEmptyString, assertStore, parseDuration } from './internal/guards.js';
import { callStore } from './internal/store-call.js';
import {
  DEFAULT_PREFIX,
  assertPrefix,
  decodeVersioned,
  deriveKeys,
  emailDigest,
  isDefaultPrefix,
  newId,
  sign,
} from './token.js';

export { MagicLinkError, ErrorCode } from './errors.js';
export { DEFAULT_PREFIX, hashEmailValue } from './token.js';

const EMAIL_RE = /^[^\s@]+@[^\s@][^\s@.]*\.[^\s@]+$/;
// Characters no address handed to a mailer or a store key should carry: C0 and
// C1 controls (header and log injection), angle brackets and quotes (a display
// name or a quoted local part smuggled into the address field).
const UNSAFE_EMAIL_CHARS = /[\p{Cc}<>"]/u;

const STORE_METHODS = ['put', 'getById', 'consume'];
const invalidPrefix = (/** @type {string} */ msg) => new MagicLinkError(ErrorCode.INVALID_PREFIX, msg);

/**
 * @typedef {object} MagicLinkRecord
 * @property {string} id
 * @property {string} email
 * @property {number} createdAt          ms epoch.
 * @property {number} expiresAt          ms epoch.
 * @property {number} [consumedAt]       ms epoch; set on successful consume.
 * @property {string} [redirectTo]       Where the caller wants the user routed after verify.
 * @property {Record<string, unknown>} [metadata]
 */

/**
 * @typedef {object} MagicLinkStore
 * @property {(record: MagicLinkRecord) => Promise<void>} put
 * @property {(id: string) => Promise<MagicLinkRecord | null>} getById
 * @property {(id: string) => Promise<boolean>} consume
 *   Atomic compare-and-set. Returns `true` when this call marked the
 *   record consumed for the first time; `false` on every subsequent
 *   call (including when the record doesn't exist / already consumed).
 *   `1`, `0` and `null` are read as `true`, `false` and `false`; any other
 *   reply is a `STORE_ERROR`, never a success.
 * @property {(email: string, ttlMs: number, hint?: { limit?: number }) => Promise<{ count: number }>} [incrRate]
 *   Optional per-email rate-limit counter. First call for a fresh
 *   key returns `{ count: 1 }`; subsequent calls before expiry return
 *   the incremented count. Required only when the caller opts in via
 *   `maxPerEmail`. `hint.limit` is that cap: a bounded store may protect a
 *   counter past it from eviction and ignore the hint otherwise.
 * @property {(email: string) => Promise<MagicLinkRecord[]>} [listByEmail]
 * @property {(email: string) => Promise<number>} [revokeByEmail]
 * @property {(id: string) => Promise<{ record: MagicLinkRecord, consumed: boolean } | null>} [getAndConsume]
 *   Optional one-step read and consume, so a consuming verify costs one
 *   store round trip. Atomically marks the record consumed when it is not
 *   yet, and resolves to the record as it was before the call plus whether
 *   this call consumed it; `null` when there is no record. Without it,
 *   `verifyMagicLink` calls `getById` and then `consume`.
 */

/**
 * @typedef {object} CreateMagicLinkOptions
 * @property {string | Buffer | Uint8Array} secret
 *   HMAC-SHA256 secret. **≥ 32 bytes.** A string is interpreted as UTF-8.
 *   Separate signing and email-hashing sub-keys are derived from it.
 * @property {string} email
 * @property {string} baseUrl
 *   The URL your `/auth/verify` route lives at. The returned `url`
 *   appends `?token=<token>` (or `&token=` if `baseUrl` already has a
 *   query string). Must be `https:`; plain `http:` is accepted for
 *   `localhost` / `127.0.0.1` / `[::1]`, or anywhere with
 *   `allowInsecureBaseUrl`.
 * @property {boolean} [allowInsecureBaseUrl=false]
 * @property {string | number} expiresIn
 *   `'15m'` / `'1h'` / a number of **milliseconds** (`900` is 0.9 s, not 15
 *   minutes; `seal` in `@exortek/crypto` reads a bare number as seconds).
 *   Longer than `maxExpiresIn` is refused.
 * @property {string | number} [maxExpiresIn='24h']
 *   Ceiling for `expiresIn`, so a typo like `'365d'` cannot mint a
 *   year-long login link.
 * @property {string} [redirectTo]
 *   Stored in the record and returned on a successful verify — never
 *   embedded in the token / URL, so it cannot be tampered with by
 *   editing the link. Must be a same-origin path (`/dashboard`) or, with
 *   `allowedRedirectOrigins`, an absolute URL on one of those origins;
 *   anything else is refused so a forgotten check in the caller cannot
 *   become an open redirect.
 * @property {string[]} [allowedRedirectOrigins]
 *   Exact origins (`'https://app.example'`) a `redirectTo` may point at.
 * @property {Record<string, unknown>} [metadata]
 * @property {boolean} [hashEmail=true]
 *   When true (default), the token's payload carries
 *   `eh = HMAC-SHA256(emailKey, email)` so `verifyMagicLink` can
 *   short-circuit a wrong-email reject before touching the store.
 *   Turn off only when you need a shorter payload and are OK with
 *   the extra store hit + slightly larger surface for token
 *   substitution attacks.
 * @property {string} [prefix='mlink_v2']
 *   Wire-format prefix. Same value must be used at verify time.
 *   `'mlink_v1'` is treated as the default: new tokens are `mlink_v2`.
 * @property {MagicLinkStore} store
 * @property {{ count: number, window: string | number }} [maxPerEmail]
 *   Opt-in per-email rate limit. `store.incrRate` is required when
 *   this is set. When the count exceeds `count` inside the window,
 *   throws `MagicLinkError` with `code: RATE_LIMITED`.
 * @property {number} [maxPendingPerEmail=5]
 *   Cap on pending links per email. After minting, the oldest pending links
 *   beyond the cap are revoked, so a flood of requests cannot pile up valid
 *   links (and an old email stops working sooner). Defaults to 5 when the
 *   store implements `listByEmail`; a store without it gets no cap unless
 *   you set one, which then fails. `Infinity` turns the cap off.
 * @property {number} [now]                   Override `Date.now()` for testing.
 */

/**
 * @typedef {object} CreateMagicLinkResult
 * @property {string} token       The compact token — embed in the emailed URL.
 * @property {string} url         `baseUrl` + `?token=<token>` — ready to email.
 * @property {string} id          Store lookup key; safe to log.
 * @property {number} expiresAt   ms epoch.
 * @property {MagicLinkRecord} record  What was persisted.
 */

/**
 * @typedef {object} VerifyMagicLinkOptions
 * @property {string | Buffer | Uint8Array} secret
 * @property {MagicLinkStore} store
 * @property {boolean} [consume=true]
 *   When true (default), a successful verify atomically marks the
 *   record consumed so a second click on the same link is rejected as
 *   `reason: 'consumed'`. Turn off if you have a two-phase verify
 *   flow (e.g. preview the destination, then confirm).
 * @property {string} [expectedEmail]
 *   Reject a valid link whose email doesn't match — useful when the
 *   caller already knows which account is pending (e.g. from a
 *   half-authenticated session).
 * @property {string} [prefix]                Must match create-time prefix.
 *   The default also accepts unexpired `mlink_v1` tokens.
 * @property {boolean} [acceptLegacy=true]
 *   Also verify links issued before v2, which were signed with the raw
 *   secret (`mlink_v1`, or a custom prefix tried with the raw secret after
 *   the sub-key fails). Such links live at most `maxExpiresIn` (24 h by
 *   default), so set `false` once that long has passed since upgrading.
 *   The default will become `false` in the next major.
 * @property {number} [now]
 */

/**
 * @typedef {'malformed' | 'bad_signature' | 'expired' | 'not_yet_valid'
 *   | 'not_found' | 'consumed' | 'email_mismatch' | 'email_binding_mismatch'
 *   | 'store_unavailable'} VerifyFailureReason
 */

/**
 * @typedef {{
 *   valid: true,
 *   id: string,
 *   email: string,
 *   redirectTo?: string,
 *   metadata?: Record<string, unknown>,
 * } | { valid: false, reason: VerifyFailureReason }} VerifyMagicLinkResult
 */

/**
 * Mint a single-use magic-link token and its accompanying URL. Send
 * the URL in an email — the package deliberately does not do that
 * itself so you keep control of the mail driver.
 *
 *   const { token, url, id } = await createMagicLink({
 *     secret: process.env.MAGIC_LINK_SECRET,
 *     email: 'user@example.com',
 *     baseUrl: 'https://myapp.com/auth/verify',
 *     expiresIn: '15m',
 *     store,
 *   })
 *   await mailer.send(email, `Sign in: ${url}`)
 *
 * @param {CreateMagicLinkOptions} options
 * @returns {Promise<CreateMagicLinkResult>}
 */
export async function createMagicLink(options) {
  if (!isObject(options)) {
    throw invalidArgument('createMagicLink.options must be an object');
  }
  const secret = coerceSecret(options.secret, 'createMagicLink.options.secret');
  const email = _requireEmail(options.email, 'createMagicLink.options.email');
  const baseUrl = _requireBaseUrl(options.baseUrl, options.allowInsecureBaseUrl === true);
  const ttlMs = parseDuration(options.expiresIn, 'createMagicLink.options.expiresIn');
  const maxTtlMs = parseDuration(
    options.maxExpiresIn ?? DEFAULT_MAX_EXPIRES_IN,
    'createMagicLink.options.maxExpiresIn',
  );
  if (ttlMs > maxTtlMs) {
    throw invalidArgument(
      `createMagicLink.options.expiresIn is ${ttlMs}ms, above maxExpiresIn (${maxTtlMs}ms). A bare number means milliseconds; raise maxExpiresIn if a longer link is intended.`,
    );
  }
  assertStore(options.store, 'createMagicLink.options.store', STORE_METHODS);
  const prefix = isUndefined(options.prefix)
    ? DEFAULT_PREFIX
    : assertPrefix(/** @type {string} */ (options.prefix), 'createMagicLink.options.prefix', invalidPrefix);
  _assertRedirectTo(options.redirectTo, options.allowedRedirectOrigins);
  if (!isUndefined(options.metadata) && !isObject(options.metadata)) {
    throw invalidArgument('createMagicLink.options.metadata must be a plain object when provided');
  }
  const hashEmail = options.hashEmail !== false; // default true
  const maxPending = _maxPending(options.maxPendingPerEmail, options.store);

  if (options.maxPerEmail !== undefined) {
    await _applyRateLimit(options.maxPerEmail, email, options.store, 'createMagicLink.options.maxPerEmail');
  }

  const now = _now(options.now);
  const id = newId();
  const keys = deriveKeys(secret);
  /** @type {{ id: string, iat: number, exp: number, eh?: string }} */
  const payload = {
    id,
    iat: Math.floor(now / 1000),
    exp: Math.floor((now + ttlMs) / 1000),
  };
  if (hashEmail) {
    payload.eh = emailDigest(keys.email, email);
  }

  const token = sign(payload, keys.sig, isDefaultPrefix(prefix) ? DEFAULT_PREFIX : prefix);
  const url = _appendTokenParam(baseUrl, token);

  /** @type {MagicLinkRecord} */
  const record = {
    id,
    email,
    createdAt: now,
    expiresAt: now + ttlMs,
  };
  if (!isUndefined(options.redirectTo)) {
    record.redirectTo = options.redirectTo;
  }
  if (!isUndefined(options.metadata)) {
    record.metadata = { ...options.metadata };
  }

  const store = options.store;
  if (maxPending === Infinity) {
    await callStore('createMagicLink.store.put', () => store.put(record));
  } else {
    // The listing runs alongside the write, so it may or may not include the
    // new link: the new link is never trimmed and counts as one of the cap.
    // A failure in either fails the mint: the token is never handed out, so a
    // record just stored is unreachable and expires on its own.
    const [, rows] = await Promise.all([
      callStore('createMagicLink.store.put', () => store.put(record)),
      callStore('createMagicLink.store.listByEmail', () =>
        /** @type {Required<MagicLinkStore>} */ (store).listByEmail(email),
      ),
    ]);
    await callStore('createMagicLink.store.trimPending', () => _trimPending(store, rows, id, maxPending, now));
  }
  return { token, url, id, expiresAt: record.expiresAt, record };
}

/**
 * Verify a magic-link token. Returns `{ valid: true, email, ... }` on
 * success, or `{ valid: false, reason }` on any expected failure.
 * Never throws on a bad link — a wrong or stale token is a normal
 * auth outcome.
 *
 * @param {string} token
 * @param {VerifyMagicLinkOptions} options
 * @returns {Promise<VerifyMagicLinkResult>}
 */
export async function verifyMagicLink(token, options) {
  if (!isObject(options)) {
    throw invalidArgument('verifyMagicLink.options must be an object');
  }
  const secret = coerceSecret(options.secret, 'verifyMagicLink.options.secret');
  assertStore(options.store, 'verifyMagicLink.options.store', STORE_METHODS);
  const prefix = isUndefined(options.prefix)
    ? DEFAULT_PREFIX
    : assertPrefix(/** @type {string} */ (options.prefix), 'verifyMagicLink.options.prefix', invalidPrefix);
  const consume = options.consume !== false; // default true
  if (!isUndefined(options.acceptLegacy) && !isBoolean(options.acceptLegacy)) {
    throw invalidArgument('verifyMagicLink.options.acceptLegacy must be a boolean when provided');
  }
  const acceptLegacy = options.acceptLegacy !== false; // default true

  const parsed = decodeVersioned(token, secret, prefix, acceptLegacy);
  if ('reason' in parsed) {
    return { valid: false, reason: parsed.reason };
  }
  const payload = /** @type {{ id: string, iat: number, exp: number, eh?: string }} */ (parsed.payload);
  const now = _now(options.now);
  const nowSec = Math.floor(now / 1000);
  if (!isNumber(payload.exp) || payload.exp <= nowSec) {
    return { valid: false, reason: 'expired' };
  }
  if (isNumber(payload.iat) && payload.iat > nowSec + 60) {
    return { valid: false, reason: 'not_yet_valid' };
  }
  if (!isString(payload.id) || payload.id.length === 0) {
    return { valid: false, reason: 'malformed' };
  }

  // If `expectedEmail` is supplied and the payload carries `eh`, we can
  // cheaply reject a wrong-email link before ever touching the store.
  if (!isUndefined(options.expectedEmail)) {
    if (!isString(options.expectedEmail)) {
      throw invalidArgument('verifyMagicLink.options.expectedEmail must be a string when provided');
    }
    if (isString(payload.eh)) {
      const expected = emailDigest(parsed.emailKey, normalizeEmail(options.expectedEmail));
      if (!_sameDigest(expected, payload.eh)) {
        return { valid: false, reason: 'email_mismatch' };
      }
    }
  }

  const expectedEmail = isUndefined(options.expectedEmail)
    ? undefined
    : normalizeEmail(/** @type {string} */ (options.expectedEmail));
  // One store call when the store can read and consume in one step. Without
  // an email hash in the token, an expectedEmail check must see the record
  // before anything is consumed, so that case keeps the read-then-consume path.
  const oneStep =
    consume && isFunction(options.store.getAndConsume) && (isUndefined(expectedEmail) || isString(payload.eh));

  let record;
  let consumedHere = false;
  try {
    if (oneStep) {
      const reply = await /** @type {Required<MagicLinkStore>} */ (options.store).getAndConsume(payload.id);
      if (reply !== null && !_isTakeReply(reply)) {
        throw new MagicLinkError(
          ErrorCode.STORE_ERROR,
          'store.getAndConsume must resolve to null or { record, consumed: boolean }',
        );
      }
      record = reply?.record ?? null;
      consumedHere = reply?.consumed === true;
    } else {
      record = await options.store.getById(payload.id);
    }
  } catch (err) {
    if (err instanceof MagicLinkError) {
      throw err;
    }
    return { valid: false, reason: 'store_unavailable' };
  }
  if (!record) {
    return { valid: false, reason: 'not_found' };
  }
  if (record.consumedAt || (oneStep && !consumedHere)) {
    return { valid: false, reason: 'consumed' };
  }
  // Cross-check the stored email against the payload's hash — protects
  // against a poisoned store row swapping the email under a valid id. On the
  // one-step path such a row has just been consumed, which is what it deserves.
  if (isString(payload.eh) && !_sameDigest(emailDigest(parsed.emailKey, record.email), payload.eh)) {
    return { valid: false, reason: 'email_binding_mismatch' };
  }
  if (!isUndefined(expectedEmail) && record.email !== expectedEmail) {
    return { valid: false, reason: 'email_mismatch' };
  }

  if (consume && !oneStep) {
    /** @type {unknown} */
    let ok;
    try {
      ok = await options.store.consume(payload.id);
    } catch {
      return { valid: false, reason: 'store_unavailable' };
    }
    if (ok !== true && ok !== 1) {
      if (ok === false || ok === 0 || ok === null) {
        return { valid: false, reason: 'consumed' };
      }
      // A driver reply passed through ('OK', a row object) is not "this call
      // consumed the link": reading it as truthy would make every link reusable.
      throw new MagicLinkError(
        ErrorCode.STORE_ERROR,
        'store.consume must resolve to true or false (1 or 0); got another value',
      );
    }
  }

  /** @type {VerifyMagicLinkResult} */
  const result = { valid: true, id: record.id, email: record.email };
  if (record.redirectTo) {
    result.redirectTo = record.redirectTo;
  }
  if (record.metadata) {
    result.metadata = record.metadata;
  }
  return result;
}

/**
 * List pending (non-consumed, non-expired) magic links for an email.
 * Handy for a "resend last email" flow. Requires the store to
 * implement `listByEmail`.
 *
 * @param {string} email
 * @param {{ store: MagicLinkStore, now?: number }} options
 * @returns {Promise<MagicLinkRecord[]>}
 */
export async function listPendingForEmail(email, options) {
  if (!isObject(options)) {
    throw invalidArgument('listPendingForEmail.options must be an object');
  }
  assertStore(options.store, 'listPendingForEmail.options.store', STORE_METHODS);
  const normalized = _requireEmail(email, 'listPendingForEmail.email');
  if (!isFunction(options.store.listByEmail)) {
    throw invalidArgument('listPendingForEmail requires store.listByEmail — the memory + Redis stores support it');
  }
  const now = _now(options.now);
  const rows =
    (await callStore('listPendingForEmail.store.listByEmail', () =>
      /** @type {Required<MagicLinkStore>} */ (options.store).listByEmail(normalized),
    )) ?? [];
  return rows.filter(r => !r.consumedAt && r.expiresAt > now);
}

/**
 * Revoke every pending magic link for an email. Useful after a
 * password reset or account termination — invalidates in-flight
 * sign-in emails that haven't been clicked yet.
 *
 * @param {string} email
 * @param {{ store: MagicLinkStore }} options
 * @returns {Promise<number>}    Count of records revoked.
 */
export async function revokeAllForEmail(email, options) {
  if (!isObject(options)) {
    throw invalidArgument('revokeAllForEmail.options must be an object');
  }
  assertStore(options.store, 'revokeAllForEmail.options.store', STORE_METHODS);
  const normalized = _requireEmail(email, 'revokeAllForEmail.email');
  if (!isFunction(options.store.revokeByEmail)) {
    throw invalidArgument('revokeAllForEmail requires store.revokeByEmail — the memory + Redis stores support it');
  }
  return callStore('revokeAllForEmail.store.revokeByEmail', () =>
    /** @type {Required<MagicLinkStore>} */ (options.store).revokeByEmail(normalized),
  );
}

// ---------------------------------------------------------------------
// internals

function _now(/** @type {number | undefined} */ override) {
  return isNumber(override) ? override : Date.now();
}

function _requireEmail(/** @type {unknown} */ v, /** @type {string} */ name) {
  // Reject over-long input before the regex (RFC 5321 caps an address at 254
  // chars) so no pathological string can reach EMAIL_RE at all.
  if (!isString(v) || v.length > 254 || UNSAFE_EMAIL_CHARS.test(v) || !EMAIL_RE.test(v.trim())) {
    throw invalidArgument(`${name} must be a well-formed email address`);
  }
  return normalizeEmail(v);
}

/**
 * The canonical form every store key, rate-limit counter and email hash
 * is computed from. Without it `Victim@x.com` and `victim@x.com` were two
 * identities: each got its own rate-limit budget, and revokeAllForEmail
 * on one spelling left links for the other alive. (Mailbox local parts
 * are case-insensitive in practice everywhere that matters.)
 *
 * @param {string} email
 * @returns {string}
 */
function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

const DEFAULT_MAX_PENDING_PER_EMAIL = 5;

/**
 * The pending-link cap in force: the caller's, or the default when the store
 * can list an email's links. `Infinity` means no cap.
 *
 * @param {unknown} value
 * @param {MagicLinkStore} store
 * @returns {number}
 */
function _maxPending(value, store) {
  if (isUndefined(value)) {
    return isFunction(store.listByEmail) ? DEFAULT_MAX_PENDING_PER_EMAIL : Infinity;
  }
  if (value === Infinity) {
    return Infinity;
  }
  if (!isInteger(value) || value < 1) {
    throw invalidArgument('createMagicLink.options.maxPendingPerEmail must be a positive integer or Infinity');
  }
  if (!isFunction(store.listByEmail)) {
    throw invalidArgument('createMagicLink.options.store must implement listByEmail when maxPendingPerEmail is set');
  }
  return value;
}

// Revoke the oldest of an email's other pending links so that, with the new
// link `newId`, at most `cap` stay pending. The revocations go out together.
async function _trimPending(
  /** @type {MagicLinkStore} */ store,
  /** @type {MagicLinkRecord[] | null | undefined} */ rows,
  /** @type {string} */ newId,
  /** @type {number} */ cap,
  /** @type {number} */ now,
) {
  const pending = (rows ?? [])
    .filter(r => r.id !== newId && !r.consumedAt && r.expiresAt > now)
    .sort((a, b) => a.createdAt - b.createdAt);
  const stale = pending.slice(0, Math.max(0, pending.length - (cap - 1)));
  await Promise.all(stale.map(r => store.consume(r.id)));
}

async function _applyRateLimit(
  /** @type {any} */ config,
  /** @type {string} */ email,
  /** @type {any} */ store,
  /** @type {string} */ name,
) {
  if (!isObject(config) || !isNumber(config.count) || config.count <= 0) {
    throw invalidArgument(`${name}.count must be a positive number`);
  }
  const windowMs = parseDuration(config.window, `${name}.window`);
  if (!isFunction(store.incrRate)) {
    throw invalidArgument(
      'createMagicLink.options.store must implement incrRate(email, ttlMs) when maxPerEmail is set',
    );
  }
  const res = await callStore('createMagicLink.store.incrRate', () =>
    store.incrRate(email, windowMs, { limit: config.count }),
  );
  if (!isObject(res) || !isNumber(res.count)) {
    throw new MagicLinkError(ErrorCode.STORE_ERROR, 'store.incrRate must return { count: number }');
  }
  if (res.count > config.count) {
    throw new MagicLinkError(
      ErrorCode.RATE_LIMITED,
      `magic-link: rate limit exceeded for this email (${res.count} in the last window; cap is ${config.count})`,
      { details: { count: res.count, cap: config.count } },
    );
  }
}

const DEFAULT_MAX_EXPIRES_IN = '24h';
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * @param {unknown} reply
 * @returns {reply is { record: MagicLinkRecord, consumed: boolean }}
 */
function _isTakeReply(reply) {
  return isObject(reply) && isObject(reply.record) && isBoolean(reply.consumed);
}

function _sameDigest(/** @type {string} */ a, /** @type {string} */ b) {
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function _requireBaseUrl(/** @type {any} */ input, /** @type {boolean} */ allowInsecure) {
  assertNonEmptyString(input, 'createMagicLink.options.baseUrl');
  const baseUrl = input;
  let url;
  try {
    url = new URL(baseUrl);
  } catch (cause) {
    throw invalidArgument('createMagicLink.options.baseUrl must be an absolute URL', { cause });
  }
  const secure = url.protocol === 'https:';
  const insecureOk = url.protocol === 'http:' && (allowInsecure || LOOPBACK_HOSTS.has(url.hostname));
  if (!secure && !insecureOk) {
    throw invalidArgument(
      `createMagicLink.options.baseUrl must be https: (got ${url.protocol}); http: is only accepted for localhost or with allowInsecureBaseUrl`,
    );
  }
  return baseUrl;
}

// Control characters and backslashes are rejected outright: browsers treat
// "\\" like "/", and CR/LF/tab are stripped from URLs, so "/\evil.example"
// and "/\tevil.example" both escape a naive "starts with a single slash" check.
const UNSAFE_REDIRECT_CHARS = /[\u0000-\u001f\u007f\\]/;

function _assertRedirectTo(/** @type {any} */ redirectTo, /** @type {any} */ allowedOrigins) {
  if (isUndefined(redirectTo)) {
    if (!isUndefined(allowedOrigins)) {
      _requireOrigins(allowedOrigins);
    }
    return;
  }
  const origins = isUndefined(allowedOrigins) ? [] : _requireOrigins(allowedOrigins);
  if (!isString(redirectTo) || redirectTo.length === 0 || UNSAFE_REDIRECT_CHARS.test(redirectTo)) {
    throw invalidArgument(
      'createMagicLink.options.redirectTo must be a non-empty string without control characters or backslashes',
    );
  }
  if (/^\/(?![/\\])/.test(redirectTo)) {
    return;
  }
  let url;
  try {
    url = new URL(redirectTo);
  } catch {
    url = null;
  }
  if (url && origins.includes(url.origin) && !url.username && !url.password) {
    return;
  }
  throw invalidArgument(
    'createMagicLink.options.redirectTo must be a same-origin path like "/dashboard", or an absolute URL on one of options.allowedRedirectOrigins',
  );
}

function _requireOrigins(/** @type {unknown} */ list) {
  if (!isArray(list)) {
    throw invalidArgument('createMagicLink.options.allowedRedirectOrigins must be an array of origins');
  }
  return list.map(entry => {
    let url;
    try {
      url = new URL(entry);
    } catch {
      url = null;
    }
    if (!url || (url.protocol !== 'https:' && url.protocol !== 'http:') || url.origin !== entry) {
      throw invalidArgument(
        `createMagicLink.options.allowedRedirectOrigins entries must be bare http(s) origins like 'https://app.example'; got ${JSON.stringify(entry)}`,
      );
    }
    return url.origin;
  });
}

function _appendTokenParam(/** @type {string} */ baseUrl, /** @type {string} */ token) {
  const hashIdx = baseUrl.indexOf('#');
  const base = hashIdx === -1 ? baseUrl : baseUrl.slice(0, hashIdx);
  const sep = base.includes('?') ? '&' : '?';
  return `${base}${sep}token=${encodeURIComponent(token)}`;
}
