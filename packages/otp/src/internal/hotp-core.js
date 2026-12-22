import { createHmac } from 'node:crypto';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { isString } from '@exortek/shared/predicates';
import { OtpError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';
import { truncate } from './digits.js';
import { decodeSecret } from '../secret.js';

// RFC 4226 / 6238 nominally specify SHA1, with 6238 explicitly opting
// SHA256 + SHA512 in. SHA224 + SHA384 aren't in the RFCs but share the
// exact same HMAC construction — enterprise flows using truncated SHA-2
// variants Just Work.
const SUPPORTED_ALGORITHMS = Object.freeze(new Set(['SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512']));

/**
 * @typedef {import('../hotp.js').OtpAlgorithm} OtpAlgorithm
 */

export function assertCounter(counter) {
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

export function assertAlgorithm(algorithm) {
  if (!SUPPORTED_ALGORITHMS.has(algorithm)) {
    throw new OtpError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `algorithm must be one of ${[...SUPPORTED_ALGORITHMS].join(', ')}; got '${algorithm}'`,
    );
  }
}

export function assertDigits(digits) {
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
export function hotpFromKey(key, counter, digits, algorithm) {
  const mac = createHmac(algorithm.toLowerCase(), key).update(counterToBuffer(counter)).digest();
  return truncate(mac, digits);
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
 * @param {string} code
 * @param {string | Buffer | Uint8Array} secret
 * @param {number} start        First counter to try (non-negative).
 * @param {number} span         How many counters past `start` to also try.
 * @param {6 | 7 | 8 | 9 | 10} digits
 * @param {OtpAlgorithm} algorithm
 * @returns {number | null}     Matched counter, or `null`.
 */
export function verifyHotpForward(code, secret, start, span, digits, algorithm, minSecretBytes, encoding) {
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
    const candidate = Buffer.from(hotpFromKey(key, start + i, digits, algorithm), 'utf8');
    if (timingSafeEqual(target, candidate) && matched === null) {
      matched = start + i;
    }
  }
  return matched;
}
