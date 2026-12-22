import crypto from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';
import { assertBytesOrString, assertOptionalObject, invalidArgument } from '../internal/guards.js';
import { hkdf } from '../kdf/hkdf.js';
import { toBuffer } from '../internal/bytes.js';
import { parseDuration } from '@exortek/shared/duration';
import { decodeStrict } from '../internal/token-encoding.js';
import { isArray, isBoolean, isBuffer, isObject, isString, isUndefined } from '@exortek/shared/predicates';

const VERSION = 0x01;
const IV_LEN = 12;
const EXP_LEN = 8;
const TAG_LEN = 16;
const HEADER_LEN = 1 + IV_LEN + EXP_LEN;
const HKDF_INFO = Buffer.from('exortek-crypto-seal-v1', 'utf8');

/**
 * @typedef {object} SealOptions
 * @property {string} [ttl]
 *   Time-to-live as a duration string with a unit: `'500ms'`, `'15m'`,
 *   `'2 hours'`, `'30d'`, `'1y'`. Whole numbers only. Bare numbers are
 *   refused; use `ttlSeconds` or `ttlMs` for those. Exactly one of `ttl`,
 *   `ttlSeconds` and `ttlMs` is required.
 * @property {number} [ttlSeconds]
 *   Time-to-live as a positive integer of seconds.
 * @property {number} [ttlMs]
 *   Time-to-live as a positive integer of milliseconds.
 * @property {number} [now=Date.now()]
 *   Injectable clock for tests. Milliseconds since Unix epoch.
 * @property {string} [context]
 *   Flow label, 1-128 bytes of UTF-8 (`'pw-reset'`, `'verify-email'`).
 *   Mixed into the key derivation, so a token sealed for one context
 *   fails with `TOKEN_TAMPERED` in any other, even under the same secret.
 *   Use one context per flow. Tokens sealed without a context only open
 *   without one.
 */

/**
 * @typedef {object} UnsealOptions
 * @property {number} [now=Date.now()]
 *   Injectable clock for tests. Milliseconds since Unix epoch.
 * @property {number} [clockSkew=0]
 *   Allowed clock skew in seconds — permits tokens up to this many seconds
 *   past their nominal expiry.
 * @property {string} [context]
 *   Flow label, 1-128 bytes of UTF-8 (`'pw-reset'`, `'verify-email'`).
 *   Mixed into the key derivation, so a token sealed for one context
 *   fails with `TOKEN_TAMPERED` in any other, even under the same secret.
 *   Use one context per flow. Tokens sealed without a context only open
 *   without one.
 */

/**
 * @typedef {object} SealResult
 * @property {any}    payload      The deserialised payload.
 * @property {number} expiresAt    Millisecond Unix timestamp.
 */

const MIN_SECRET_BYTES = 32;

/**
 * A seal secret is the HKDF input key: an empty string or a short
 * password-like value gives no real protection (`seal(x, '')` used to
 * work). Require at least 32 bytes — `crypto.randomBytes(32)` or 32+
 * characters of a high-entropy string.
 *
 * @param {unknown} secret
 */
function assertSealSecret(secret) {
  assertBytesOrString(secret, 'secret');
  const length = isString(secret) ? Buffer.byteLength(secret, 'utf8') : /** @type {Uint8Array} */ (secret).length;
  if (length < MIN_SECRET_BYTES) {
    throw invalidArgument(
      `secret must be at least ${MIN_SECRET_BYTES} bytes; got ${length}. Generate one with crypto.randomBytes(32).`,
    );
  }
}

/**
 * Encrypt and time-stamp an arbitrary JSON-serialisable payload into a short
 * opaque token, suitable for password-reset links, email-verification codes,
 * magic-link tokens, or any single-use ticket that needs to expire on its own.
 *
 * The token is authenticated (AES-256-GCM) — tampering flips it to invalid on
 * {@link unseal}. The expiry is part of the authenticated data, so an
 * attacker can't extend a token by editing bytes. The encryption key is
 * derived from `secret` via HKDF-SHA-256; the same `secret` will always
 * derive the same key.
 *
 * **When to reach for {@link seal} vs. a JWT:** JWT is a signed, publicly
 * inspectable envelope built to a JOSE standard, meant for stateless auth
 * between services. `seal` is an *encrypted* opaque token — smaller, no
 * standard to argue about, payload is private. Reach for it when the payload
 * ("reset user 42's password", "confirm this email") is not something the
 * bearer should read, and the token doesn't have to interoperate with anyone
 * else.
 *
 * @param {any}                          payload   Any JSON-serialisable value.
 * @param {string | Buffer | Uint8Array} secret    Key material. Anything with
 *                                                  ≥ 32 bytes required; use
 *                                                  random bytes or a long
 *                                                  high-entropy string.
 * @param {SealOptions}                  options
 * @returns {string}                                base64url token.
 * @throws {CryptoError}   With code:
 *   - `INVALID_ARGUMENT` if `payload` is not JSON-serialisable, `secret` /
 *     the TTL option are invalid, or the derived expiry overflows the token's
 *     8-byte timestamp field
 *
 * @example
 * // Password-reset link — 1-hour ticket
 * const token = seal({ userId: 42, purpose: 'pw-reset' }, RESET_SECRET, { ttl: '1h' })
 * res.redirect(`/reset?t=${token}`)
 *
 * @example
 * // Email verification — 24 hours
 * const token = seal({ email }, VERIFY_SECRET, { ttl: '24h' })
 */
export function seal(payload, secret, options) {
  assertSealSecret(secret);
  assertOptionalObject(options, 'options');
  const ttlMs = _resolveTtlMs(options);
  const now = options.now ?? Date.now();
  if (!Number.isFinite(now) || now < 0) {
    throw invalidArgument(`options.now must be a non-negative finite number (ms since epoch); got ${_describe(now)}`);
  }
  const expiresAt = now + ttlMs;
  if (!Number.isSafeInteger(expiresAt)) {
    throw invalidArgument(
      `expiry (now + ttl) exceeds Number.MAX_SAFE_INTEGER — pick a shorter ttl or a smaller now (got ${now} + ${ttlMs})`,
    );
  }
  const context = _assertContext(options.context);
  const plaintext = _serialise(payload);
  const key = _deriveKey(secret, context);
  const iv = crypto.randomBytes(IV_LEN);
  const header = Buffer.alloc(HEADER_LEN);
  header[0] = VERSION;
  iv.copy(header, 1);
  header.writeBigUInt64BE(BigInt(expiresAt), 1 + IV_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(header);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([header, ciphertext, tag]).toString('base64url');
}

/**
 * Verify and open a token produced by {@link seal}.
 *
 * Throws with a stable {@link ErrorCode} so callers can distinguish the three
 * failure modes for UX purposes:
 *
 *   - `TOKEN_MALFORMED` — the token bytes are truncated or use an unknown
 *     version. Almost always means the input never was a valid token.
 *   - `TOKEN_TAMPERED` — GCM authentication failed. Wrong secret, or the
 *     bytes were edited. Do not distinguish these to the user.
 *   - `TOKEN_EXPIRED` — token was valid but its TTL has passed. Ask the user
 *     to request a fresh one ("this link has expired").
 *
 * **Secret rotation.** `secret` may be a single key or an array `[newest, …older]`.
 * Each is tried in order; the first that authenticates wins. Rotate by (a) issuing
 * new tokens with a fresh secret, (b) unsealing with `[fresh, previous]` until the
 * previous secret's TTL horizon has passed, then (c) dropping the old entry. Cost
 * is one HKDF + one AES-GCM per unmatched secret — cheap for 2–3 keys.
 *
 * @param {string}                                                           token   `base64url` from {@link seal}.
 * @param {string | Buffer | Uint8Array | Array<string | Buffer | Uint8Array>} secret  Key material, or an array of keys for rotation.
 * @param {UnsealOptions}                                                    [options]
 * @returns {SealResult}
 * @throws {CryptoError}
 *
 * @example
 * try {
 *   const { payload } = unseal(req.query.t, RESET_SECRET)
 *   await resetPassword(payload.userId)
 * } catch (err) {
 *   if (err.code === ErrorCode.TOKEN_EXPIRED)   return renderExpiredPage()
 *   if (err.code === ErrorCode.TOKEN_TAMPERED)  return render404()
 *   throw err
 * }
 *
 * @example
 * // Rotate SEAL_SECRET without invalidating in-flight tokens:
 * const { payload } = unseal(token, [SEAL_SECRET_NEW, SEAL_SECRET_OLD], { clockSkew: 5 })
 */
export function unseal(token, secret, options) {
  if (!isString(token)) {
    throw new CryptoError(
      ErrorCode.TOKEN_MALFORMED,
      `token must be a string (base64url from seal()); got ${_describe(token)}`,
    );
  }
  const secrets = isArray(secret) ? secret : [secret];
  if (secrets.length === 0) {
    throw invalidArgument('secret list is empty — pass at least one key (or an array of keys for rotation)');
  }
  for (const s of secrets) {
    assertSealSecret(s);
  }
  assertOptionalObject(options, 'options');
  const context = _assertContext(options?.context);
  const bytes = decodeStrict(token, ErrorCode.TOKEN_MALFORMED);
  if (bytes.length < HEADER_LEN + TAG_LEN) {
    throw new CryptoError(
      ErrorCode.TOKEN_MALFORMED,
      `token is truncated — need at least ${HEADER_LEN + TAG_LEN} bytes after base64url decode, got ${bytes.length}. Ensure the value was not clipped by URL length limits or logging redaction.`,
    );
  }
  if (bytes[0] !== VERSION) {
    throw new CryptoError(
      ErrorCode.TOKEN_MALFORMED,
      `unknown token version 0x${bytes[0].toString(16)} (this library emits 0x${VERSION.toString(16).padStart(2, '0')}). The token was probably not produced by @exortek/crypto.`,
    );
  }
  const iv = bytes.subarray(1, 1 + IV_LEN);
  const expiresAt = Number(bytes.readBigUInt64BE(1 + IV_LEN));
  const header = bytes.subarray(0, HEADER_LEN);
  const tag = bytes.subarray(bytes.length - TAG_LEN);
  const ciphertext = bytes.subarray(HEADER_LEN, bytes.length - TAG_LEN);

  let plaintext = null;
  let lastCause;
  for (const s of secrets) {
    const key = _deriveKey(s, context);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_LEN });
    decipher.setAAD(header);
    decipher.setAuthTag(tag);
    try {
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      break;
    } catch (cause) {
      lastCause = cause;
    }
  }
  if (plaintext === null) {
    throw new CryptoError(
      ErrorCode.TOKEN_TAMPERED,
      `token authentication failed against ${secrets.length === 1 ? 'the provided secret' : `all ${secrets.length} provided secrets`} — wrong secret, tampered bytes, or a token issued with a rotated secret. Never render this hint to end users; treat it as unauthenticated.`,
      { cause: lastCause },
    );
  }

  // Expiry is inside the AAD, so we only trust it after auth succeeds.
  const now = options?.now ?? Date.now();
  // A NaN / string / -Infinity `now` makes `now > expiresAt` false for every
  // token, so expiry would silently stop being enforced.
  if (typeof now !== 'number' || !Number.isFinite(now)) {
    throw invalidArgument(`options.now must be a finite number of milliseconds; got ${_describe(now)}`);
  }
  const skew = options?.clockSkew ?? 0;
  // NaN / Infinity / negative would turn the expiry comparison into a
  // no-op (`now - NaN > exp` is always false) and never expire a token.
  if (!Number.isFinite(skew) || skew < 0) {
    throw invalidArgument(`options.clockSkew must be a non-negative finite number of seconds; got ${_describe(skew)}`);
  }
  const skewMs = skew * 1000;
  if (now > expiresAt + skewMs) {
    const overdueSec = Math.round((now - expiresAt) / 1000);
    throw new CryptoError(
      ErrorCode.TOKEN_EXPIRED,
      `token expired ${overdueSec}s ago (expiresAt=${new Date(expiresAt).toISOString()}, now=${new Date(now).toISOString()}). Ask the user to request a fresh one.`,
      { cause: { expiresAt, now } },
    );
  }

  let payload;
  try {
    payload = JSON.parse(plaintext.toString('utf8'));
  } catch (cause) {
    throw new CryptoError(
      ErrorCode.TOKEN_MALFORMED,
      'token payload is not valid JSON — the token authenticated correctly but its plaintext could not be parsed. This indicates a producer / consumer version mismatch.',
      { cause },
    );
  }
  return { payload, expiresAt };
}

function _serialise(payload) {
  let s;
  try {
    s = JSON.stringify(payload);
  } catch (cause) {
    throw invalidArgument(
      'payload is not JSON-serialisable — remove BigInt, cyclic references, or non-plain objects before sealing',
      { cause },
    );
  }
  if (s === undefined) {
    throw invalidArgument(
      'payload serialises to undefined — the root value is undefined, a function, or a symbol. Wrap it in an object: seal({ value: yourPayload }, secret, { ttl })',
    );
  }
  return Buffer.from(s, 'utf8');
}

/**
 * @private — cheap describe helper for arguments in error messages.
 */
function _describe(v) {
  if (v === null || v === undefined) {
    return String(v);
  }
  if (isString(v)) {
    return `a string of length ${v.length}`;
  }
  // Bare typeof for number: isNumber rejects NaN, but _describe must be
  // able to name a NaN in a diagnostic ("number NaN") instead of falling
  // through to the generic constructor-name fallback.
  if (typeof v === 'number' || isBoolean(v)) {
    return `${typeof v} ${v}`;
  }
  if (isBuffer(v)) {
    return `Buffer of length ${v.length}`;
  }
  if (v instanceof Uint8Array) {
    return `Uint8Array of length ${v.length}`;
  }
  return isObject(v) ? (v.constructor?.name ?? 'object') : typeof v;
}

// HKDF result cache. seal/unseal run on the hot path (every session

// verify), and the secret → key derivation is fully deterministic, so
// re-deriving per call is pure waste. Only STRING secrets are cached:
// strings are immutable, whereas a Buffer's contents can be mutated
// (e.g. zeroized) after the fact, which would make an identity-keyed
// cache silently serve a key for material that no longer exists.
const KEY_CACHE_MAX = 8;
/** @type {Map<string, Buffer>} */
const _keyCache = new Map();

const MAX_CONTEXT_BYTES = 128;

/**
 * @param {unknown} context
 * @returns {string | undefined}
 */
function _assertContext(context) {
  if (isUndefined(context)) {
    return undefined;
  }
  if (
    !isString(context) ||
    Buffer.byteLength(context, 'utf8') < 1 ||
    Buffer.byteLength(context, 'utf8') > MAX_CONTEXT_BYTES
  ) {
    throw invalidArgument(
      `options.context must be a string of 1-${MAX_CONTEXT_BYTES} bytes (one label per flow, e.g. 'pw-reset'); got ${_describe(context)}`,
    );
  }
  return context;
}

function _deriveKey(secret, context) {
  const cacheable = isString(secret);
  // Length-prefixed context keeps (secret, context) pairs unambiguous.
  const cacheKey = cacheable
    ? context === undefined
      ? `n:${secret}`
      : `c:${context.length}:${context}:${secret}`
    : undefined;
  if (cacheable) {
    const hit = _keyCache.get(cacheKey);
    if (hit) {
      return hit;
    }
  }
  const key = hkdf(toBuffer(secret, 'secret'), {
    salt: Buffer.of(VERSION),
    info: context === undefined ? HKDF_INFO : Buffer.concat([HKDF_INFO, Buffer.of(0), Buffer.from(context, 'utf8')]),
    length: 32,
    hash: 'sha256',
  });
  if (cacheable) {
    if (_keyCache.size >= KEY_CACHE_MAX) {
      // Drop the oldest entry — realistic deployments hold 1-3 secrets
      // (current + rotation tail), so eviction is a safety valve, not a
      // steady-state path.
      _keyCache.delete(_keyCache.keys().next().value);
    }
    _keyCache.set(cacheKey, key);
  }
  return key;
}

/**
 * @param {SealOptions | undefined} options
 * @returns {number} milliseconds
 */
function _resolveTtlMs(options) {
  const given = ['ttl', 'ttlSeconds', 'ttlMs'].filter(name => !isUndefined(options?.[name]));
  if (given.length !== 1) {
    throw invalidArgument(
      `pass exactly one of options.ttl (duration string like '1h'), options.ttlSeconds or options.ttlMs; got ${given.length === 0 ? 'none' : given.join(' and ')}`,
    );
  }
  const name = given[0];
  const value = options[name];
  if (name === 'ttl') {
    return _parseTtl(value);
  }
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw invalidArgument(`options.${name} must be a positive integer; got ${_describe(value)}`);
  }
  return name === 'ttlSeconds' ? value * 1000 : value;
}

// A bare number means seconds to some callers and milliseconds to others, so
// `ttl` only takes strings that name their unit.
const UNITLESS_RE = /^\s*-?[\d.]+\s*$/;

function _parseTtl(ttl) {
  if (!isString(ttl) || UNITLESS_RE.test(ttl)) {
    throw invalidArgument(
      `options.ttl must be a duration string with a unit ('15m', '24h', '7d'); got ${_describe(ttl)}. For a plain number use options.ttlSeconds or options.ttlMs.`,
    );
  }
  let ms;
  try {
    ms = parseDuration(ttl);
  } catch (cause) {
    throw invalidArgument(`options.ttl string ${JSON.stringify(ttl)} does not parse — use e.g. '15m', '1h', '7d'`, {
      cause,
    });
  }
  if (ttl.includes('.') || !Number.isSafeInteger(ms) || ms <= 0) {
    throw invalidArgument(
      `options.ttl must be a positive whole-number duration; got ${JSON.stringify(ttl)} (write '90m', not '1.5h')`,
    );
  }
  return ms;
}
