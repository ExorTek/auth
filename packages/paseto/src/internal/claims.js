/**
 * PASETO registered claims (§Registered Claims). Unlike JWT's numeric
 * `NumericDate`, PASETO time claims (`exp` / `nbf` / `iat`) are **ISO
 * 8601 datetime strings**. This module stamps them on the way out and
 * validates them (plus `iss` / `sub` / `aud`) on the way in.
 */

import { parseDuration, isAmbiguousBareMs } from '@exortek/shared/duration';
import { isString, isObject, isArray } from '@exortek/shared/predicates';

import { PasetoError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';

/**
 * @param {unknown} value
 * @param {string} name
 * @returns {number}
 */
const asMs = (value, name) => {
  if (value === undefined) {
    return 0;
  }
  if (isAmbiguousBareMs(value)) {
    throw invalidArgument(
      `${name}: ${JSON.stringify(value)} is ambiguous — a bare number is milliseconds here; pass a unit such as '1h' or '30s'`,
    );
  }
  try {
    return parseDuration(/** @type {string | number} */ (value));
  } catch (err) {
    throw invalidArgument(`${name}: ${/** @type {Error} */ (err).message}`, { cause: err });
  }
};

/**
 * Return a copy of `payload` with the registered claims applied. A claim
 * option is authoritative: when both the option and the payload carry the
 * claim, the option wins (same as `@exortek/jwt`), so caller-controlled
 * input cannot pick its own `iss` / `aud` / `sub`. `payload.exp` together
 * with `expiresIn` is refused as ambiguous, and `expiresIn` must be
 * positive. Claims without a matching option are kept as given.
 *
 * @param {Record<string, unknown>} payload
 * @param {object} [options]
 * @param {string | number} [options.expiresIn]   positive duration → `exp`
 * @param {string | number} [options.notBefore]   duration → `nbf`
 * @param {boolean} [options.iat=true]            stamp `iat` = now
 * @param {string} [options.issuer]               sets `iss`
 * @param {string} [options.subject]              sets `sub`
 * @param {string} [options.audience]             sets `aud`
 * @param {string} [options.jti]                  sets `jti`
 * @param {Date} [now=new Date()]
 * @returns {Record<string, unknown>}
 */
export function applyClaims(payload, options = {}, now = new Date()) {
  const out = { ...payload };
  const nowMs = now.getTime();

  if (options.iat !== false) {
    out.iat = new Date(nowMs).toISOString();
  }
  if (options.expiresIn !== undefined) {
    if (Object.hasOwn(payload, 'exp')) {
      throw invalidArgument('payload.exp and options.expiresIn are both set; pass only one');
    }
    const ttl = asMs(options.expiresIn, 'expiresIn');
    if (!(ttl > 0)) {
      throw invalidArgument('expiresIn must be a positive duration');
    }
    out.exp = new Date(nowMs + ttl).toISOString();
  }
  if (options.notBefore !== undefined) {
    out.nbf = new Date(nowMs + asMs(options.notBefore, 'notBefore')).toISOString();
  }
  for (const [opt, claim] of /** @type {const} */ ([
    ['issuer', 'iss'],
    ['subject', 'sub'],
    ['audience', 'aud'],
    ['jti', 'jti'],
  ])) {
    if (options[opt] !== undefined) {
      out[claim] = options[opt];
    }
  }
  return out;
}

// RFC 3339 date-time with a mandatory zone, as PASETO requires.
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i;

/**
 * Parse an RFC 3339 claim into epoch ms, or throw INVALID_TOKEN.
 *
 * @param {unknown} value
 * @param {string} claim
 * @returns {number}
 */
function claimTime(value, claim) {
  const ms = isString(value) && RFC3339_RE.test(value) ? Date.parse(value) : NaN;
  if (Number.isNaN(ms) || !sameCalendarFields(/** @type {string} */ (value), ms)) {
    throw new PasetoError(ErrorCode.INVALID_TOKEN, `${claim} claim is not a valid ISO 8601 datetime`);
  }
  return ms;
}

/**
 * `Date.parse` rolls an impossible date over (`2027-02-31` becomes March 3,
 * `T24:00` the next day). Shift the parsed instant back into the input's
 * own offset and require the date and time fields to come out unchanged.
 *
 * @param {string} value   an RFC 3339 string that `Date.parse` accepted
 * @param {number} ms      its epoch milliseconds
 * @returns {boolean}
 */
function sameCalendarFields(value, ms) {
  const zone = value.slice(19).replace(/^\.\d+/, '');
  let offsetMs = 0;
  if (zone !== 'Z' && zone !== 'z') {
    const sign = zone[0] === '-' ? -1 : 1;
    offsetMs = sign * (Number(zone.slice(1, 3)) * 60 + Number(zone.slice(4, 6))) * 60_000;
  }
  const local = new Date(ms + offsetMs);
  if (Number.isNaN(local.getTime())) {
    return false;
  }
  return local.toISOString().slice(0, 19) === `${value.slice(0, 10)}T${value.slice(11, 19)}`;
}

/**
 * Validate the registered claims on a decoded payload. Throws a typed
 * `PasetoError` on the first failure.
 *
 * @param {Record<string, unknown>} payload
 * @param {object} [options]
 * @param {string | number} [options.clockTolerance=0]  slack for exp/nbf
 * @param {boolean} [options.ignoreExp=false]
 * @param {boolean} [options.ignoreNbf=false]
 * @param {boolean} [options.requireExp=true]   reject a claims object without `exp`; `false` accepts one
 * @param {string | number} [options.maxAge]    require `iat`, no older than this
 *
 * A present `iat` must be a valid datetime and not later than now + clockTolerance.
 * @param {string} [options.issuer]     required `iss`
 * @param {string} [options.subject]    required `sub`
 * @param {string} [options.audience]   required `aud` (matches string or array member)
 * @param {Date} [now=new Date()]
 */
export function validateClaims(payload, options = {}, now = new Date()) {
  if (!isObject(payload)) {
    return;
  }
  const nowMs = now.getTime();
  const tolerance = asMs(options.clockTolerance, 'clockTolerance');
  if (tolerance < 0) {
    throw invalidArgument('clockTolerance must not be negative');
  }

  if (options.requireExp !== false && payload.exp === undefined) {
    throw new PasetoError(
      ErrorCode.CLAIM_MISMATCH,
      'exp claim is required (pass requireExp: false to accept a token without exp)',
    );
  }
  if (options.maxAge !== undefined && payload.iat === undefined) {
    throw new PasetoError(ErrorCode.CLAIM_MISMATCH, 'iat claim is required when maxAge is set');
  }
  if (payload.iat !== undefined) {
    const iat = claimTime(payload.iat, 'iat');
    if (iat > nowMs + tolerance) {
      throw new PasetoError(ErrorCode.CLAIM_MISMATCH, 'iat is in the future');
    }
    if (options.maxAge !== undefined && nowMs - tolerance > iat + asMs(options.maxAge, 'maxAge')) {
      throw new PasetoError(ErrorCode.CLAIM_MISMATCH, 'token is older than maxAge');
    }
  }

  if (!options.ignoreExp && payload.exp !== undefined) {
    if (nowMs - tolerance >= claimTime(payload.exp, 'exp')) {
      throw new PasetoError(ErrorCode.TOKEN_EXPIRED, 'token has expired (exp)');
    }
  }
  if (!options.ignoreNbf && payload.nbf !== undefined) {
    if (nowMs + tolerance < claimTime(payload.nbf, 'nbf')) {
      throw new PasetoError(ErrorCode.TOKEN_NOT_YET_VALID, 'token is not yet valid (nbf)');
    }
  }

  if (options.issuer !== undefined && payload.iss !== options.issuer) {
    throw new PasetoError(ErrorCode.INVALID_ISSUER, `iss mismatch: expected ${options.issuer}`);
  }
  if (options.subject !== undefined && payload.sub !== options.subject) {
    throw new PasetoError(ErrorCode.INVALID_SUBJECT, `sub mismatch: expected ${options.subject}`);
  }
  if (options.audience !== undefined) {
    const aud = payload.aud;
    const ok = isArray(aud) ? aud.includes(options.audience) : aud === options.audience;
    if (!ok) {
      throw new PasetoError(ErrorCode.INVALID_AUDIENCE, `aud mismatch: expected ${options.audience}`);
    }
  }
}
