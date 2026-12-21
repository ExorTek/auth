import { createHmac } from 'node:crypto';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { OtpError, ErrorCode } from './internal/errors.js';
import { invalidArgument } from './internal/guards.js';
import { truncate } from './internal/digits.js';
import { decodeSecret } from './secret.js';
import { isArray, isString } from '@exortek/shared/predicates';

// RFC 4226 / 6238 nominally specify SHA1, with 6238 explicitly opting
// SHA256 + SHA512 in. SHA224 + SHA384 aren't in the RFCs but share the
// exact same HMAC construction — enterprise flows using truncated SHA-2
// variants Just Work.
const SUPPORTED_ALGORITHMS = Object.freeze(new Set(['SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512']));

/**
 * @typedef {'SHA1' | 'SHA224' | 'SHA256' | 'SHA384' | 'SHA512'} OtpAlgorithm
 */

/**
 * @typedef {object} HotpOptions
 * @property {6 | 7 | 8 | 9 | 10} [digits=6]
 *   Length of the emitted code. 6 is the universal default — Google
 *   Authenticator, Microsoft Authenticator, Yubico, and every other
 *   mainstream app agree on 6. Twilio Authy accepts 7. Aegis / 2FAS /
 *   FreeOTP / 1Password / Bitwarden accept 6-10. Values above 10
 *   would emit non-uniform digits and are refused.
 * @property {number} [minSecretBytes=10]
 *   Shortest decoded secret accepted. The default keeps 80-bit legacy
 *   secrets working; RFC 4226 asks for 128 bits, so pass 16 for new setups.
 * @property {'base32' | 'hex'} [encoding]
 *   Force how a string secret is read. Without it a string is probed as
 *   base32 first, then hex. Pass `'hex'` for hex-stored secrets.
 * @property {OtpAlgorithm} [algorithm='SHA1']
 *   HMAC algorithm. **`SHA1` is the only value that works everywhere** —
 *   Google Authenticator and Microsoft Authenticator only accept SHA-1.
 *   `SHA256` and `SHA512` are supported by Twilio Authy (SHA-256 only),
 *   Aegis, 2FAS, FreeOTP, 1Password, Bitwarden, and Yubico
 *   Authenticator. Stick with SHA-1 for public-facing enrollment;
 *   SHA-256/512 only when you control the client too.
 */

/**
 * @typedef {object} HotpVerifyOptions
 * @property {6 | 7 | 8 | 9 | 10} [digits=6]
 * @property {OtpAlgorithm} [algorithm='SHA1']
 * @property {number} [minSecretBytes=10]  See {@link HotpOptions}.
 * @property {'base32' | 'hex'} [encoding]  See {@link HotpOptions}.
 * @property {number} [window=1]
 *   Counter drift tolerance — accept codes in the range
 *   `[counter, counter + window]`. HOTP always looks *ahead* (never
 *   behind) because used counters can never be replayed. Set to 0 for
 *   strict single-counter verify.
 */

function assertCounter(counter) {
  if (!Number.isInteger(counter) || counter < 0) {
    throw invalidArgument(`hotp.counter must be a non-negative integer; got ${counter}`);
  }
  // JavaScript's max safe integer covers ~2^53 — well beyond any realistic
  // HOTP counter. If someone bumps a counter past this they have bigger
  // problems, but we refuse to overflow silently.
  if (counter > Number.MAX_SAFE_INTEGER) {
    throw invalidArgument('hotp.counter exceeds Number.MAX_SAFE_INTEGER');
  }
}

function assertAlgorithm(algorithm) {
  if (!SUPPORTED_ALGORITHMS.has(algorithm)) {
    throw new OtpError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `algorithm must be one of ${[...SUPPORTED_ALGORITHMS].join(', ')}; got '${algorithm}'`,
    );
  }
}

function assertDigits(digits) {
  // RFC 4226 mandates a minimum of 6; the upper bound is dictated by the
  // 31-bit dynamic-truncation output (2^31 = 2,147,483,648). Codes with
  // 10 digits are the widest useful width — Bitwarden / 1Password accept
  // them. Values above 10 would emit non-uniform digits (leading digit
  // always 0/1) and we refuse rather than produce a subtly biased code.
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) {
    throw invalidArgument(`hotp.options.digits must be an integer in [6, 10]; got ${digits}`);
  }
}

// The HOTP core spec (RFC 4226 §5.1): counter is a 64-bit big-endian
// integer. JavaScript numbers cover 53 bits safely, which is more than
// enough for time-based counters but we still write the full 8 bytes.
function counterToBuffer(counter) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter), 0);
  return buf;
}

// HMAC + truncate over an ALREADY-DECODED key Buffer. The hot inner core
// shared by hotp / verify / resync loops — callers validate digits /
// algorithm / counter once and decode the secret once, so a 500-counter
// resync scan doesn't re-run base32 decoding 500 times.
function _hotpFromKey(key, counter, digits, algorithm) {
  const mac = createHmac(algorithm.toLowerCase(), key).update(counterToBuffer(counter)).digest();
  return truncate(mac, digits);
}

/**
 * RFC 4226 HOTP — HMAC-based one-time password.
 *
 * @param {string | Buffer | Uint8Array} secret
 * @param {number} counter
 * @param {HotpOptions} [options]
 * @returns {string}                Zero-padded N-digit code.
 */
export function hotp(secret, counter, options = {}) {
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? 'SHA1';
  assertDigits(digits);
  assertAlgorithm(algorithm);
  assertCounter(counter);

  return _hotpFromKey(
    decodeSecret(secret, { minBytes: options.minSecretBytes, encoding: options.encoding }),
    counter,
    digits,
    algorithm,
  );
}

/**
 * Verify a counter-based OTP, returning the *matched counter* on
 * success (so the caller can advance their stored value) or `null`
 * when nothing in the drift window matched.
 *
 * The compare is timing-safe. Every candidate counter in the window
 * is checked even after a match — the constant-time property does
 * not extend across the loop, but the input is derived from a
 * pre-computed hash, not the user's guess, so this is safe.
 *
 * @param {unknown} code    User-supplied candidate (string of digits).
 * @param {string | Buffer | Uint8Array} secret
 * @param {number} counter  Current stored counter.
 * @param {HotpVerifyOptions} [options]
 * @returns {number | null} Matched counter (advance to `matched + 1`)
 *                          or `null` on no match.
 */
export function verifyHotp(code, secret, counter, options = {}) {
  if (!isString(code) || code.length === 0) {
    return null;
  }
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? 'SHA1';
  const window = options.window ?? 1;
  assertDigits(digits);
  assertAlgorithm(algorithm);
  assertCounter(counter);
  if (!Number.isInteger(window) || window < 0 || window > 10) {
    throw invalidArgument(`verifyHotp.options.window must be an integer in [0, 10]; got ${window}`);
  }

  return _verifyHotpForward(code, secret, counter, window, digits, algorithm, options.minSecretBytes, options.encoding);
}

/**
 * Shared forward-scan core for {@link verifyHotp} and {@link verifyTotp}.
 *
 * Validates the code shape, then timing-safely scans the counters
 * `[start, start + span]`. Deliberately has **no `span` upper bound** —
 * `verifyHotp` applies its own `[0, 10]` window guard before calling in,
 * while `verifyTotp` legitimately needs a span of up to `2 × window`
 * (its symmetric skew window mapped onto a forward-only HOTP scan). The
 * two concepts were previously coupled, which made any TOTP `window > 5`
 * throw `HOTP window must be an integer in [0, 10]`.
 *
 * @private
 * @unstable This export exists so `verifyTotp` can share the timing-safe
 * forward scan without re-implementing it. It is **not** part of the
 * public API — the underscore prefix, the `@private` tag, and this
 * note are all signals that the signature can move to `internal/`,
 * change shape, or disappear entirely in any future release with no
 * major-version bump. Do not import it from `@exortek/otp/hotp`.
 *
 * @param {string} code
 * @param {string | Buffer | Uint8Array} secret
 * @param {number} start        First counter to try (non-negative).
 * @param {number} span         How many counters past `start` to also try.
 * @param {6 | 7 | 8 | 9 | 10} digits
 * @param {OtpAlgorithm} algorithm
 * @returns {number | null}     Matched counter, or `null`.
 */
export function _verifyHotpForward(code, secret, start, span, digits, algorithm, minSecretBytes, encoding) {
  assertDigits(digits);
  assertAlgorithm(algorithm);
  // Reject obviously wrong shapes upfront — but do NOT skip the loop
  // when the shape matches so timing doesn't leak "known length".
  if (!isString(code) || code.length !== digits || !/^\d+$/.test(code)) {
    return null;
  }
  // Decode once, outside the loop — base32 decoding per candidate would be
  // pure waste on a wide window.
  const key = decodeSecret(secret, { minBytes: minSecretBytes, encoding });
  const target = Buffer.from(code, 'utf8');
  let matched = null;
  for (let i = 0; i <= span; i++) {
    const candidate = Buffer.from(_hotpFromKey(key, start + i, digits, algorithm), 'utf8');
    if (timingSafeEqual(target, candidate) && matched === null) {
      matched = start + i;
    }
  }
  return matched;
}

/**
 * @typedef {object} ResyncOptions
 * @property {number} [minSecretBytes=10]  Shortest decoded secret accepted.
 * @property {'base32' | 'hex'} [encoding]  See {@link HotpOptions}.
 * @property {number} [startCounter=0]
 *   Where to start scanning. Almost always the last known-good counter
 *   from your database.
 * @property {number} [maxLookAhead=500]
 *   How far ahead of `startCounter` we scan. RFC 4226 §7.4 does not
 *   specify a bound; production deployments use 100–1000 depending on
 *   how often tokens might drift.
 * @property {6 | 7 | 8 | 9 | 10} [digits=6]
 * @property {OtpAlgorithm} [algorithm='SHA1']
 */

/**
 * RFC 4226 §7.4 counter resynchronisation. Given two consecutive OTPs
 * the user typed off a hardware token that drifted, find the counter
 * value that makes both codes match — code #1 at some counter `N`
 * and code #2 at exactly `N+1`. Returns the *next* counter to store
 * (`N + 2`) on success, or `null` when the pair is not consistent.
 *
 * The scan is bounded by `maxLookAhead`; requests further off than
 * that fail rather than hanging.
 *
 *   const nextCounter = resynchronize(secret, ['847362', '128394'], {
 *     startCounter: userRow.hotpCounter,
 *   })
 *   if (nextCounter === null) return res.status(400).end('resync failed')
 *   await db.users.update(userId, { hotpCounter: nextCounter })
 *
 * @param {string | Buffer | Uint8Array} secret
 * @param {[string, string]} codes                Two consecutive user-entered codes.
 * @param {ResyncOptions} [options]
 * @returns {number | null}
 */
export function resynchronize(secret, codes, options = {}) {
  if (!isArray(codes) || codes.length !== 2) {
    throw new OtpError(
      ErrorCode.INVALID_ARGUMENT,
      'resynchronize: codes must be an array of exactly two consecutive OTPs',
    );
  }
  const [code1, code2] = codes;
  if (!isString(code1) || !isString(code2)) {
    return null;
  }
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? 'SHA1';
  const startCounter = options.startCounter ?? 0;
  const maxLookAhead = options.maxLookAhead ?? 500;
  assertDigits(digits);
  assertAlgorithm(algorithm);
  assertCounter(startCounter);
  if (!Number.isInteger(maxLookAhead) || maxLookAhead < 1 || maxLookAhead > 10_000) {
    throw new OtpError(
      ErrorCode.INVALID_ARGUMENT,
      `resynchronize: maxLookAhead must be an integer in [1, 10000]; got ${maxLookAhead}`,
    );
  }

  // Scan forward looking for a counter N where hotp(N) === code1 AND
  // hotp(N+1) === code2. This is O(maxLookAhead) HMACs, cheap. Decode the
  // secret once — not per candidate counter.
  const key = decodeSecret(secret, { minBytes: options.minSecretBytes, encoding: options.encoding });
  const t1 = Buffer.from(code1, 'utf8');
  const t2 = Buffer.from(code2, 'utf8');
  for (let i = 0; i <= maxLookAhead; i++) {
    const c1 = Buffer.from(_hotpFromKey(key, startCounter + i, digits, algorithm), 'utf8');
    if (!timingSafeEqual(t1, c1)) {
      continue;
    }
    const c2 = Buffer.from(_hotpFromKey(key, startCounter + i + 1, digits, algorithm), 'utf8');
    if (timingSafeEqual(t2, c2)) {
      return startCounter + i + 2;
    }
  }
  return null;
}
