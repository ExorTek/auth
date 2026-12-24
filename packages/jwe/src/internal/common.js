/**
 * Cross-surface helpers shared by the compact and JSON serializations —
 * plaintext ↔ bytes conversion, optional `exp` stamping, `exp` / `nbf`
 * enforcement,
 * and `crit` (RFC 7516 §4.1.13) validation.
 */

import { isObject, isBytes, isArray, isString, isNumber, isFunction } from '@exortek/shared/predicates';
import * as sc from '@exortek/shared/crit';
import { makeMergeHeaderBag, makeAssertHeaderString } from '@exortek/shared/header-bag';
import { parseDuration, isAmbiguousBareMs } from '@exortek/shared/duration';
import { JweError, ErrorCode } from './errors.js';
import { invalidArgument, assertNonNegativeInt } from './guards.js';

const BARE_NUMBER_RE = /^\s*\d+(?:\.\d+)?\s*$/;

/**
 * Header parameters defined by the JOSE specs. `crit` must not list them
 * (RFC 7516 §4.1.13): they are already understood or ignorable by definition.
 */
const REGISTERED_HEADERS = new Set([
  'alg',
  'enc',
  'zip',
  'jku',
  'jwk',
  'kid',
  'x5u',
  'x5c',
  'x5t',
  'x5t#S256',
  'typ',
  'cty',
  'crit',
  'epk',
  'apu',
  'apv',
  'iv',
  'tag',
  'p2s',
  'p2c',
]);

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
 * Enforce the `exp` and `nbf` claims if the decrypted payload carries
 * them. The token is expired from the second of `exp` on (RFC 7519
 * §4.1.4: the current time must be before it) and not valid before `nbf`
 * (§4.1.5), each widened by `clockTolerance`. A present but non-numeric
 * claim is rejected rather than skipped.
 *
 * @param {unknown} payload
 * @param {{ clockTolerance?: number | string }} options
 */
export function enforceExpiry(payload, options) {
  if (!isPlainObject(payload)) {
    return;
  }
  const { exp, nbf } = /** @type {Record<string, unknown>} */ (payload);
  if (exp === undefined && nbf === undefined) {
    return;
  }
  const now = Math.floor(Date.now() / 1000);
  const tolerance = resolveClockTolerance(options);
  if (exp !== undefined) {
    if (!isNumber(exp) || !Number.isFinite(exp)) {
      throw new JweError(ErrorCode.INVALID_PAYLOAD, '"exp" claim must be a finite NumericDate.');
    }
    if (now >= exp + tolerance) {
      throw new JweError(ErrorCode.TOKEN_EXPIRED, `token expired at ${new Date(exp * 1000).toISOString()}.`);
    }
  }
  if (nbf !== undefined) {
    if (!isNumber(nbf) || !Number.isFinite(nbf)) {
      throw new JweError(ErrorCode.INVALID_PAYLOAD, '"nbf" claim must be a finite NumericDate.');
    }
    if (nbf > now + tolerance) {
      throw new JweError(
        ErrorCode.TOKEN_NOT_YET_VALID,
        `token is not valid before ${new Date(nbf * 1000).toISOString()}.`,
      );
    }
  }
}

/**
 * Validate the `crit` header (RFC 7516 §4.1.13): every listed parameter
 * must be understood by the caller (`knownCriticalHeaders`) and actually
 * present in the header.
 *
 * @param {Record<string, unknown>} header
 * @param {Iterable<string>} [knownCriticalHeaders]
 */
export function checkCrit(header, knownCriticalHeaders) {
  // `zip` (RFC 7516 §4.1.3) is not implemented. Decrypting anyway would hand
  // back the still-deflated bytes as if they were the plaintext.
  if (header.zip !== undefined) {
    throw new JweError(ErrorCode.INVALID_HEADER, `"zip" (${JSON.stringify(header.zip)}) is not supported.`);
  }
  const crit = header.crit;
  if (crit === undefined) {
    return;
  }
  assertNoSpecDefinedCrit(crit);
  try {
    sc.assertVerifySide(crit, header, [], knownCriticalHeaders);
  } catch (err) {
    const unknownCrit = isObject(err) && 'critName' in err;
    throw new JweError(
      unknownCrit ? ErrorCode.CRIT_UNSUPPORTED : ErrorCode.INVALID_HEADER,
      err instanceof Error ? err.message : String(err),
    );
  }
}

/**
 * JWE-specific `crit` rule on top of the shared checks: a spec-defined
 * parameter is understood by definition and must not be listed.
 *
 * @param {unknown} crit
 */
function assertNoSpecDefinedCrit(crit) {
  if (!isArray(crit)) {
    return;
  }
  for (const name of /** @type {unknown[]} */ (crit)) {
    if (isString(name) && REGISTERED_HEADERS.has(name) && name !== 'crit') {
      throw new JweError(ErrorCode.INVALID_HEADER, `"crit" must not list the spec-defined parameter "${name}".`);
    }
  }
}

/**
 * Apply the dedicated `options.crit` (as `@exortek/jwt` and `@exortek/jws`
 * take it) to the protected header. Naming `crit` both here and in
 * `options.header` is ambiguous and refused.
 *
 * @param {Record<string, unknown>} header
 * @param {unknown} crit
 * @param {string} fnName
 */
export function applyCritOption(header, crit, fnName) {
  if (crit === undefined) {
    return;
  }
  if (header.crit !== undefined) {
    throw invalidArgument(`${fnName}: pass crit either as options.crit or in options.header, not both.`);
  }
  header.crit = isArray(crit) ? [...crit] : crit;
}

/**
 * Producer-side `crit` check: well-formed, and every listed name is
 * actually present in the header.
 *
 * @param {Record<string, unknown>} header
 */
export function assertCritForEncrypt(header) {
  if (header.crit === undefined) {
    return;
  }
  assertNoSpecDefinedCrit(header.crit);
  try {
    sc.assertSignSide(header.crit, header);
  } catch (err) {
    throw new JweError(ErrorCode.INVALID_HEADER, err instanceof Error ? err.message : String(err));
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

/**
 * Read a numeric limit option: the fallback when unset, else a
 * non-negative safe integer. A string such as `'8kb'` would compare as
 * `NaN` and switch the limit off, so it is refused.
 *
 * @param {Record<string, unknown>} options
 * @param {string} name
 * @param {number} fallback
 * @param {string} fnName
 * @returns {number}
 */
export function readLimit(options, name, fallback, fnName) {
  const value = options[name];
  if (value === undefined) {
    return fallback;
  }
  assertNonNegativeInt(value, `${fnName}.options.${name}`);
  return /** @type {number} */ (value);
}

/**
 * Validate and materialise `knownCriticalHeaders` once: must be an iterable
 * of strings, never a string itself (iterating it would opt in to each of
 * its characters). Returning an array keeps single-use iterables (generators,
 * `Set#values()`) working across checks and recipients.
 *
 * @param {unknown} value
 * @param {string} fnName
 * @returns {string[] | undefined}
 */
export function assertKnownCriticalHeaders(value, fnName) {
  if (value === undefined) {
    return undefined;
  }
  const iterable = isArray(value) || (isObject(value) && isFunction(/** @type {any} */ (value)[Symbol.iterator]));
  if (!iterable) {
    throw invalidArgument(`${fnName}.options.knownCriticalHeaders must be an iterable of strings.`);
  }
  const list = [.../** @type {Iterable<unknown>} */ (value)];
  if (!list.every(isString)) {
    throw invalidArgument(`${fnName}.options.knownCriticalHeaders must be an iterable of strings.`);
  }
  return /** @type {string[]} */ (list);
}

/**
 * Refuse a header whose `kid` is present but not a string (RFC 7516
 * §4.1.6). The header is attacker-chosen and reaches the caller's key
 * resolver before any tag is checked: an object or array there could
 * turn a lookup such as `db.keys.findOne({ kid })` into a query operator.
 *
 * @param {Record<string, unknown>} header
 */
export function assertHeaderKid(header) {
  if (header.kid !== undefined && !isString(header.kid)) {
    throw new JweError(ErrorCode.INVALID_HEADER, '"kid" header parameter must be a string.');
  }
}

/**
 * Names `options.header` may not carry: set by the library (`alg`, `enc`,
 * the ECDH-ES `epk` / `apu` / `apv`) or not implemented (`zip`), so the
 * bag cannot emit a header the sender never applied.
 */
const RESERVED_BAG_NAMES = ['alg', 'enc', 'zip', 'epk', 'apu', 'apv'];

/**
 * Merge `options.header` into a protected header: an object or nothing,
 * own keys only, no `__proto__`, no reserved name, string `typ` / `kid` /
 * `cty`. `crit` stays allowed here: it is how a sender marks an extension
 * critical.
 */
export const mergeProtectedHeaderBag = makeMergeHeaderBag(JweError, ErrorCode, RESERVED_BAG_NAMES);

/**
 * Same merge for a JSON recipient's unprotected header, where `crit` is
 * refused too: RFC 7516 §4.1.13 requires it to be integrity protected.
 */
export const mergeRecipientHeaderBag = makeMergeHeaderBag(JweError, ErrorCode, [...RESERVED_BAG_NAMES, 'crit']);

/** Refuse a non-string top-level `kid` option. */
export const assertHeaderStringOption = makeAssertHeaderString(JweError, ErrorCode);
