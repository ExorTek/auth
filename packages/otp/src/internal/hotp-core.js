import { createHmac } from 'node:crypto';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { isString } from '@exortek/shared/predicates';
import { assertAlgorithm, assertDigits } from './params.js';
import { truncate } from './digits.js';
import { decodeSecret } from '../secret.js';

// The HOTP core spec (RFC 4226 §5.1): counter is a 64-bit big-endian
// integer. JavaScript numbers cover 53 bits safely, which is more than
// enough for time-based counters but we still write the full 8 bytes.
function counterToBuffer(/** @type {number | bigint} */ counter) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter), 0);
  return buf;
}

// HMAC + truncate over an ALREADY-DECODED key Buffer. The hot inner core
// shared by hotp / verify / resync loops — callers validate digits /
// algorithm / counter once and decode the secret once, so a 500-counter
// resync scan doesn't re-run base32 decoding 500 times.
export function hotpFromKey(
  /** @type {Buffer} */ key,
  /** @type {number | bigint} */ counter,
  /** @type {number} */ digits,
  /** @type {import('../hotp.js').OtpAlgorithm} */ algorithm,
) {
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
 * @param {import('../hotp.js').OtpAlgorithm} algorithm
 * @returns {number | null}     Matched counter, or `null`.
 */
export function verifyHotpForward(
  code,
  secret,
  start,
  span,
  digits,
  algorithm,
  /** @type {number | undefined} */ minSecretBytes,
  /** @type {any} */ encoding,
) {
  return scanHotpForward(code, secret, start, span, digits, algorithm, minSecretBytes, encoding)?.counter ?? null;
}

/**
 * {@link verifyHotpForward} that also hands back the decoded key, so a
 * caller that needs it after a match (the TOTP replay marker) does not
 * decode the secret a second time.
 *
 * @param {string} code
 * @param {string | Buffer | Uint8Array} secret
 * @param {number} start
 * @param {number} span
 * @param {6 | 7 | 8 | 9 | 10} digits
 * @param {import('../hotp.js').OtpAlgorithm} algorithm
 * @param {number | undefined} minSecretBytes
 * @param {any} encoding
 * @returns {{ counter: number, key: Buffer } | null}
 */
export function scanHotpForward(code, secret, start, span, digits, algorithm, minSecretBytes, encoding) {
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
  return matched === null ? null : { counter: matched, key };
}
