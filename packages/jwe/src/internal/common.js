/**
 * Cross-surface helpers shared by the compact and JSON serializations —
 * plaintext ↔ bytes conversion, optional `exp` stamping / enforcement,
 * and `crit` (RFC 7516 §4.1.13) validation.
 */

import { isObject, isBytes, isArray, isString, isNumber } from '@exortek/shared/predicates';
import { parseDuration, isAmbiguousBareMs } from '@exortek/shared/duration';
import { JweError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';

const BARE_NUMBER_RE = /^\s*\d+(?:\.\d+)?\s*$/;

/** Header parameters this package understands and processes itself. */
const UNDERSTOOD_HEADERS = new Set(['alg', 'enc', 'epk', 'apu', 'apv', 'kid', 'crit']);

/**
 * @param {unknown} value
 * @returns {boolean} True for a plain (claims-style) object — not bytes, not an array.
 */
function isPlainObject(value) {
  return isObject(value) && !isBytes(value) && !isArray(value);
}

/**
 * Encode a payload into the plaintext byte string, stamping `exp` when
 * `expiresIn` is set and the payload is a JSON object.
 *
 * @param {unknown} payload
 * @param {{ expiresIn?: string | number }} options
 * @returns {Buffer}
 */
export function encodePlaintext(payload, options) {
  if (isBytes(payload)) {
    return Buffer.from(/** @type {Buffer | Uint8Array} */ (payload));
  }
  if (isString(payload)) {
    return Buffer.from(/** @type {string} */ (payload), 'utf8');
  }

  let value = payload;
  if (options.expiresIn !== undefined && isPlainObject(payload)) {
    if (isAmbiguousBareMs(options.expiresIn)) {
      throw invalidArgument(
        `encrypt.options.expiresIn: ${JSON.stringify(options.expiresIn)} is ambiguous — a bare number is milliseconds here; pass a unit such as '1h' or '30s'`,
      );
    }
    const exp = Math.floor((Date.now() + parseDuration(options.expiresIn)) / 1000);
    value = { .../** @type {Record<string, unknown>} */ (payload), exp };
  }
  return Buffer.from(JSON.stringify(value), 'utf8');
}

/**
 * Interpret recovered plaintext — parsed JSON when it is valid JSON, the
 * raw `Buffer` otherwise (binary payloads round-trip untouched).
 *
 * @param {Buffer} plaintext
 * @returns {unknown}
 */
export function decodePlaintext(plaintext) {
  try {
    return JSON.parse(plaintext.toString('utf8'));
  } catch {
    return plaintext;
  }
}

/**
 * Resolve `clockTolerance` to seconds. Accepts the same grammar as
 * `@exortek/jwt`: a bare number or numeric string is seconds, a string with
 * a unit (`'30s'`, `'2m'`) goes through the shared duration parser. Anything
 * else throws, so a malformed value can never silently disable expiry.
 *
 * @param {{ clockTolerance?: number | string }} options
 * @returns {number} Non-negative seconds.
 */
export function resolveClockTolerance(options) {
  const input = options.clockTolerance;
  if (input === undefined) {
    return 0;
  }
  let seconds;
  if (isNumber(input)) {
    seconds = input;
  } else if (isString(input) && BARE_NUMBER_RE.test(input)) {
    seconds = Number(input);
  } else if (isString(input)) {
    try {
      seconds = parseDuration(input) / 1000;
    } catch (cause) {
      throw invalidArgument(`clockTolerance: ${JSON.stringify(input)} is not a valid duration.`, { cause });
    }
  } else {
    throw invalidArgument('clockTolerance must be a number of seconds or a duration string.');
  }
  if (!Number.isFinite(seconds) || seconds < 0) {
    throw invalidArgument('clockTolerance must be a finite, non-negative duration.');
  }
  return seconds;
}

/**
 * Enforce an `exp` claim if the decrypted payload carries one. A present
 * but non-numeric `exp` is rejected rather than skipped.
 *
 * @param {unknown} payload
 * @param {{ clockTolerance?: number | string }} options
 */
export function enforceExpiry(payload, options) {
  if (!isPlainObject(payload)) {
    return;
  }
  const exp = /** @type {Record<string, unknown>} */ (payload).exp;
  if (exp === undefined) {
    return;
  }
  if (!isNumber(exp) || !Number.isFinite(exp)) {
    throw new JweError(ErrorCode.INVALID_PAYLOAD, '"exp" claim must be a finite NumericDate.');
  }
  const now = Math.floor(Date.now() / 1000);
  const tolerance = resolveClockTolerance(options);
  if (now > exp + tolerance) {
    throw new JweError(ErrorCode.TOKEN_EXPIRED, `token expired at ${new Date(exp * 1000).toISOString()}.`);
  }
}

/**
 * Validate the `crit` header (RFC 7516 §4.1.13): every listed parameter
 * must be understood by the caller (`knownCriticalHeaders`) and actually
 * present in the header.
 *
 * @param {Record<string, unknown>} header
 * @param {{ knownCriticalHeaders?: string[] }} options
 */
export function checkCrit(header, options) {
  // `zip` (RFC 7516 §4.1.3) is not implemented. Decrypting anyway would hand
  // back the still-deflated bytes as if they were the plaintext.
  if (header.zip !== undefined) {
    throw new JweError(ErrorCode.INVALID_HEADER, `"zip" (${JSON.stringify(header.zip)}) is not supported.`);
  }
  const crit = header.crit;
  if (crit === undefined) {
    return;
  }
  if (!isArray(crit)) {
    throw new JweError(ErrorCode.INVALID_HEADER, '"crit" must be an array of header parameter names.');
  }
  const known = new Set(options.knownCriticalHeaders ?? []);
  for (const name of /** @type {unknown[]} */ (crit)) {
    if (!isString(name)) {
      throw new JweError(ErrorCode.INVALID_HEADER, '"crit" entries must be strings.');
    }
    if (UNDERSTOOD_HEADERS.has(name) && name !== 'crit') {
      continue;
    }
    if (!known.has(name)) {
      throw new JweError(
        ErrorCode.CRIT_UNSUPPORTED,
        `unsupported critical header parameter "${name}" — pass it in knownCriticalHeaders if you handle it.`,
      );
    }
    if (!(name in header)) {
      throw new JweError(
        ErrorCode.INVALID_HEADER,
        `critical header parameter "${name}" is listed in "crit" but absent.`,
      );
    }
  }
}

/**
 * Assert a decoded protected header is a JSON object.
 *
 * @param {unknown} header
 * @returns {Record<string, unknown>}
 */
export function assertHeaderObject(header) {
  if (!isPlainObject(header)) {
    throw new JweError(ErrorCode.INVALID_HEADER, 'protected header is not a JSON object.');
  }
  return /** @type {Record<string, unknown>} */ (header);
}
