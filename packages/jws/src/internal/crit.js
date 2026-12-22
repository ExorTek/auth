/**
 * `crit` header validation (RFC 7515 §4.1.11) — adapter over the
 * shared implementation.
 *
 * On sign: every name in `crit` must be present as a header parameter,
 * `crit` cannot list itself, and the array must be non-empty.
 *
 * On verify: every name in `crit` must be either a header parameter
 * this library understands out of the box (currently just `b64`) or
 * explicitly opted-in via the `knownCriticalHeaders` verify option.
 * Unknown critical parameters raise {@link ErrorCode.CRIT_UNSUPPORTED}.
 */

import { makeCritSignAssert, makeCritVerifyAssert } from '@exortek/shared/jose-sig';

import { JwsError, ErrorCode } from './errors.js';

/**
 * Critical header names this package recognises without an explicit
 * opt-in from the verifier.
 *   - `b64` (RFC 7797) — the unencoded-payload marker
 */
export const KNOWN_CRIT = Object.freeze(new Set(['b64']));

export const assertSignSide = makeCritSignAssert(JwsError, ErrorCode);

export const assertVerifySide = makeCritVerifyAssert(JwsError, ErrorCode, KNOWN_CRIT);

/**
 * Resolve the RFC 7797 `b64` header parameter. One decision point for
 * compact, detached and decode: `b64` must be a boolean, and `false`
 * is only honoured when `crit` lists `b64` (RFC 7797 §6).
 *
 * @param {Record<string, unknown>} header
 * @returns {boolean} `true` when the payload is base64url-encoded (default)
 */
export function resolveB64(header) {
  if (!('b64' in header)) {
    return true;
  }
  if (typeof header.b64 !== 'boolean') {
    throw new JwsError(ErrorCode.INVALID_HEADER, 'b64 header parameter must be a boolean (RFC 7797 §3)');
  }
  if (header.b64 === false && !(Array.isArray(header.crit) && header.crit.includes('b64'))) {
    throw new JwsError(ErrorCode.INVALID_HEADER, 'b64:false requires "b64" in crit (RFC 7797 §6)');
  }
  return header.b64;
}

/**
 * `alg`, `crit` and `b64` have dedicated sign options; accepting them in
 * the free-form `header` bag would let a caller bypass those checks.
 *
 * @param {Record<string, unknown>} extra
 * @param {string} where
 */
export function assertNoReservedHeaders(extra, where) {
  for (const name of ['alg', 'crit', 'b64']) {
    if (name in extra) {
      throw new JwsError(
        ErrorCode.INVALID_HEADER,
        `${where}: "${name}" is set through its dedicated option, not options.header`,
      );
    }
  }
}
