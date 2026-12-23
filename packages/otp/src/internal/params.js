/**
 * The HOTP / TOTP parameter rules, shared by code generation, verification and
 * the provisioning URI.
 */

import { OtpError, ErrorCode } from './errors.js';
import { isFiniteNumber } from '@exortek/shared/predicates';
import { invalidArgument } from './guards.js';

// RFC 4226 / 6238 nominally specify SHA1, with 6238 explicitly opting
// SHA256 + SHA512 in. SHA224 + SHA384 aren't in the RFCs but share the
// exact same HMAC construction — enterprise flows using truncated SHA-2
// variants Just Work.
export const SUPPORTED_ALGORITHMS = Object.freeze(new Set(['SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512']));

export function assertCounter(/** @type {any} */ counter) {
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

export function assertAlgorithm(/** @type {any} */ algorithm) {
  if (!SUPPORTED_ALGORITHMS.has(algorithm)) {
    throw new OtpError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `algorithm must be one of ${[...SUPPORTED_ALGORITHMS].join(', ')}; got '${algorithm}'`,
    );
  }
}

export function isDigits(/** @type {any} */ digits) {
  return Number.isInteger(digits) && digits >= 6 && digits <= 10;
}

export function isPeriod(/** @type {any} */ period) {
  return Number.isInteger(period) && period >= 1 && period <= 3600;
}

export function assertDigits(/** @type {any} */ digits) {
  // RFC 4226 mandates a minimum of 6; the upper bound is dictated by the
  // 31-bit dynamic-truncation output (2^31 = 2,147,483,648). Codes with
  // 10 digits are the widest useful width — Bitwarden / 1Password accept
  // them. Values above 10 would emit non-uniform digits (leading digit
  // always 0/1) and we refuse rather than produce a subtly biased code.
  if (!isDigits(digits)) {
    throw invalidArgument(`hotp.options.digits must be an integer in [6, 10]; got ${digits}`);
  }
}

export function assertPeriod(/** @type {any} */ period) {
  if (!isPeriod(period)) {
    throw invalidArgument(`totp.options.period must be an integer in [1, 3600] seconds; got ${period}`);
  }
}

export function assertT0(/** @type {any} */ t0) {
  if (!Number.isFinite(t0)) {
    throw invalidArgument(`totp.options.t0 must be a finite number of seconds; got ${t0}`);
  }
}

/**
 * A "now" override in ms since the epoch. A string, a negative value or one
 * past 2^53 would reach the counter arithmetic and fail there with a raw
 * runtime error, or be coerced silently.
 *
 * @param {unknown} timestamp
 * @param {string} name
 */
export function assertTimestamp(timestamp, name) {
  if (!isFiniteNumber(timestamp) || timestamp < 0 || timestamp > Number.MAX_SAFE_INTEGER) {
    throw invalidArgument(`${name} must be a finite number of ms since the epoch in [0, 2^53 - 1]; got ${timestamp}`);
  }
}
