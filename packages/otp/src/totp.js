import { hotp } from './hotp.js';
import { verifyHotpForward } from './internal/hotp-core.js';
import { invalidArgument, assertNonEmptyString } from './internal/guards.js';
import { assertPeriod, assertT0, assertTimestamp } from './internal/params.js';
import { decodeSecret } from './secret.js';
import { createHash } from 'node:crypto';
import { readIncrCount } from '@exortek/shared/incr-count';
import { isString } from '@exortek/shared/predicates';

const DEFAULT_PERIOD = 30;

/**
 * @typedef {import('./hotp.js').OtpAlgorithm} OtpAlgorithm
 */

/**
 * @typedef {object} TotpOptions
 * @property {6 | 7 | 8 | 9 | 10} [digits=6]
 * @property {OtpAlgorithm} [algorithm='SHA1']
 * @property {number} [minSecretBytes=10]  Shortest decoded secret accepted.
 * @property {'base32' | 'hex'} [encoding]  See {@link HotpOptions}.
 * @property {number} [period=30]        Seconds per code. RFC 6238 default is 30.
 * @property {number} [timestamp]        Override "now" in ms since epoch.
 *                                       Useful for testing; production
 *                                       code should leave it undefined.
 * @property {number} [t0=0]             Epoch offset in seconds — RFC 6238
 *                                       calls this "T0". Almost every
 *                                       deployment leaves it at 0 (Unix
 *                                       epoch); a handful of legacy SecurID
 *                                       migrations use a custom start.
 */

/**
 * @typedef {object} ReplayGuard
 * @property {{
 *   incr:   (key: string, ttlMs: number) => Promise<{ count: number }>,
 * }} store
 *   Any store shaped like the `@exortek/security` rate-limit stores —
 *   memory / Redis / custom all satisfy this duck type. `incr` must
 *   resolve to `{ count }` with a positive integer count; any other reply
 *   (a bare number, a `[count, ttl]` pair, a raw Redis client's answer)
 *   throws `INVALID_ARGUMENT`. The guard uses
 *   the store's **atomic** `incr` (Redis `INCR`) as a compare-and-set so
 *   two concurrent requests carrying the same code can't both pass — a
 *   `get`-then-`set` pair would leave a TOCTOU window open.
 * @property {string} key
 *   Caller-provided namespace (typically the user id). We compose the
 *   real store key as `otp:used:<key>:<counter>` — the counter alone
 *   would collide across users.
 */

/**
 * @typedef {object} TotpVerifyOptions
 * @property {6 | 7 | 8 | 9 | 10} [digits=6]
 * @property {number} [minSecretBytes=10]  Shortest decoded secret accepted.
 * @property {'base32' | 'hex'} [encoding]  See {@link HotpOptions}.
 * @property {OtpAlgorithm} [algorithm='SHA1']
 * @property {number} [period=30]
 * @property {number} [window=1]
 *   Skew tolerance in periods. `window: 1` accepts `T-1`, `T`, and
 *   `T+1` — the same tolerance Google Authenticator applies internally.
 *   `window: 0` is strict; `window: 2+` gets progressively less
 *   defensive against brute-force.
 * @property {number} [timestamp]        Override "now" (ms since epoch). A
 *                                       finite number in [0, 2^53 - 1];
 *                                       anything else throws `INVALID_ARGUMENT`.
 * @property {number} [t0=0]             Epoch offset in seconds. Match the value
 *                                       used at enrollment.
 * @property {ReplayGuard} [replay]
 *   Opt-in replay defence: after a successful verify we mark that
 *   specific counter as "used" for the remaining validity of the
 *   window, so a stolen code can't be reused inside its slop period.
 *   Requires an async store.
 * @property {number} [afterCounter]
 *   Stateless replay defence: reject any code whose matched counter is
 *   `<= afterCounter`. Persist the `counter` returned by
 *   {@link verifyTotpDetailed} (e.g. a `last_totp_step` column) and pass it
 *   back on the next attempt — no store needed.
 */

/**
 * @typedef {{ valid: true, counter: number, delta: number } | { valid: false }} TotpVerifyResult
 *   `counter` is the matched time step (store it as `afterCounter`);
 *   `delta` is its offset from the current step, in periods.
 */

function counterForTimestamp(/** @type {number} */ timestampMs, /** @type {number} */ period, t0 = 0) {
  return Math.floor((timestampMs / 1000 - t0) / period);
}

/**
 * Current TOTP for the given secret.
 *
 * @param {string | Buffer | Uint8Array} secret
 * @param {TotpOptions} [options]
 * @returns {string}
 */
export function totp(secret, options = {}) {
  const period = options.period ?? DEFAULT_PERIOD;
  const timestamp = options.timestamp ?? Date.now();
  const t0 = options.t0 ?? 0;
  assertPeriod(period);
  assertT0(t0);
  assertTimestamp(timestamp, 'totp.options.timestamp');
  const counter = counterForTimestamp(timestamp, period, t0);
  return hotp(secret, counter, {
    digits: options.digits,
    algorithm: options.algorithm,
    minSecretBytes: options.minSecretBytes,
    encoding: options.encoding,
  });
}

/**
 * Seconds remaining before the current TOTP code rolls over. Handy for
 * the countdown ring most 2FA screens show.
 *
 * @param {number} [period=30]
 * @param {number} [timestamp]     ms since epoch, default Date.now().
 * @param {number} [t0=0]          Epoch offset in seconds (RFC 6238 "T0").
 *                                 Pass the same value used at enrollment so
 *                                 the countdown lines up with `totp`.
 * @returns {number}               Whole seconds in `(0, period]`.
 */
export function remainingSeconds(period = DEFAULT_PERIOD, timestamp = Date.now(), t0 = 0) {
  assertPeriod(period);
  assertT0(t0);
  assertTimestamp(timestamp, 'remainingSeconds.timestamp');
  const secondsIntoPeriod = Math.floor(timestamp / 1000 - t0) % period;
  return period - secondsIntoPeriod;
}

/**
 * Verify a TOTP code with configurable drift tolerance.
 *
 * Returns `true` on success or `false` on any failure. Never throws for
 * user-input problems — a wrong code is a normal auth-outcome, not an
 * error. Replay protection is **opt-in**: pass `options.replay` (shared
 * store) or `options.afterCounter` (a stored last step) — without either,
 * a code stays valid for its whole skew window and can be reused. Use
 * {@link verifyTotpDetailed} to learn the matched step.
 *
 * @param {unknown} code
 * @param {string | Buffer | Uint8Array} secret
 * @param {TotpVerifyOptions} [options]
 * @returns {Promise<boolean>}
 */
export async function verifyTotp(code, secret, options = {}) {
  return (await verifyTotpDetailed(code, secret, options)).valid;
}

/**
 * Like {@link verifyTotp}, but reports which time step matched so the
 * caller can persist it and pass it back as `options.afterCounter`
 * (RFC 6238 §5.2: the verifier must not accept a second attempt of the
 * same OTP).
 *
 * @example
 * const res = await verifyTotpDetailed(input, secret, { afterCounter: user.lastTotpStep })
 * if (!res.valid) return unauthorized()
 * await db.users.update(user.id, { lastTotpStep: res.counter })
 *
 * @param {unknown} code
 * @param {string | Buffer | Uint8Array} secret
 * @param {TotpVerifyOptions} [options]
 * @returns {Promise<TotpVerifyResult>}
 */
export async function verifyTotpDetailed(code, secret, options = {}) {
  const period = options.period ?? DEFAULT_PERIOD;
  const window = options.window ?? 1;
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? 'SHA1';
  const timestamp = options.timestamp ?? Date.now();
  const t0 = options.t0 ?? 0;
  assertPeriod(period);
  assertT0(t0);
  assertTimestamp(timestamp, 'verifyTotp.options.timestamp');
  if (!Number.isInteger(window) || window < 0 || window > 10) {
    throw invalidArgument(`verifyTotp.options.window must be an integer in [0, 10]; got ${window}`);
  }
  const afterCounter = options.afterCounter;
  if (afterCounter !== undefined && (!Number.isInteger(afterCounter) || afterCounter < 0)) {
    throw invalidArgument(`verifyTotp.options.afterCounter must be a non-negative integer; got ${afterCounter}`);
  }
  if (options.replay) {
    assertNonEmptyString(options.replay.key, 'verifyTotp.options.replay.key');
    if (typeof options.replay.store?.incr !== 'function') {
      throw invalidArgument('verifyTotp.options.replay.store must provide an incr(key, ttlMs) function');
    }
  }

  if (!isString(code) || code.length === 0) {
    return { valid: false };
  }

  const center = counterForTimestamp(timestamp, period, t0);
  const start = Math.max(0, center - window);
  const end = center + window;
  if (!Number.isSafeInteger(end)) {
    throw invalidArgument('verifyTotp: options.timestamp and options.t0 give a time step past 2^53 - 1');
  }

  // Symmetric skew window mapped onto a forward-only HOTP scan: try every
  // counter in [start, end]. Uses the shared core directly (not verifyHotp)
  // so the span — up to 2×window — isn't rejected by HOTP's [0, 10] guard.
  const matched = verifyHotpForward(
    code,
    secret,
    start,
    end - start,
    digits,
    algorithm,
    options.minSecretBytes,
    options.encoding,
  );
  if (matched === null) {
    return { valid: false };
  }

  // A step at or before the caller's stored last step was already used.
  if (afterCounter !== undefined && matched <= afterCounter) {
    return { valid: false };
  }

  // Replay guard: mark the specific matched counter with a TTL that
  // covers the *remaining* window. A code accepted at T-1 can still be
  // replayed inside T+window until the window rolls off — we block that.
  //
  // Use the store's atomic `incr` as a compare-and-set: the first use
  // creates the key (count === 1) and is allowed; any concurrent or later
  // use sees another count and is rejected. This closes the TOCTOU window a
  // separate get-then-set would leave open under concurrency.
  if (options.replay) {
    const key = replayKey(options.replay.key, secret, matched, options);
    // TTL: until the matched counter leaves the acceptance window, i.e.
    // until the window centre passes `matched + window`. Measured from the
    // matched counter, not from now: a code matched ahead of the centre
    // stays acceptable up to (2·window + 1) periods, longer than a fixed
    // (window + 1) — the marker would expire first and the code replay.
    const windowEndMs = ((matched + window + 1) * period + t0) * 1000;
    const ttlMs = Math.max(1, windowEndMs - timestamp);
    // A reply in any other shape would leave `count` undefined and let
    // every replay through, so it is refused instead of read leniently.
    const count = readIncrCount(
      await options.replay.store.incr(key, ttlMs),
      'verifyTotp.options.replay.store.incr',
      invalidArgument,
    );
    if (count !== 1) {
      return { valid: false };
    }
  }

  return { valid: true, counter: matched, delta: matched - center };
}

// Namespace the store key by a *hashed* secret so we never write the
// raw secret to a shared store. The counter alone would collide across
// users; the caller's `key` disambiguates them.
function replayKey(
  /** @type {string} */ callerKey,
  /** @type {string | Buffer | Uint8Array} */ secret,
  /** @type {number} */ counter,
  /** @type {any} */ options,
) {
  // Hash the decoded key bytes, not the spelling: lowercase, spaced and
  // padded forms of one base32 secret must land on the same marker.
  const key = decodeSecret(secret, {
    encoding: options.encoding,
    minBytes: options.minSecretBytes,
  });
  const digest = createHash('sha256').update(key).digest('hex').slice(0, 16);
  return `otp:used:${callerKey}:${digest}:${counter}`;
}
