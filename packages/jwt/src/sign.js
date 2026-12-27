/**
 * JWT signing (RFC 7519). Emits a compact JWS carrying the claims set.
 *
 * `alg` is **mandatory** on every call. `alg: 'none'` is refused up
 * front. Claims injection (`exp` / `nbf` / `iat` / `iss` / `aud` /
 * `sub` / `jti` / `nonce`) and duration parsing happen in `claims.js`;
 * `returnMetadata` returns the token with its `jti`, `kid` and times.
 */

import { assertSignSide as assertCritSign } from './internal/crit.js';
import { makeAssertHeaderString, makeMergeHeaderBag } from '@exortek/shared/header-bag';
import { isArray, isNumber, isObject, isString } from '@exortek/shared/predicates';

import { JwtError, ErrorCode } from './internal/errors.js';
import { assertNonEmptyString, assertObject } from './internal/guards.js';
import { lookup as lookupAlg } from './internal/algorithms.js';
import { normalizeKey } from './internal/keys.js';
import { encode as b64uEncode, encodeJson as b64uEncodeJson } from './internal/base64url.js';
import { injectClaims } from './claims.js';

/**
 * `alg` and `crit` have dedicated sign options, and `b64` (RFC 7797) would
 * switch to an unencoded payload that JWT does not use; the free-form
 * `header` bag may not carry them.
 */
const mergeHeaderBag = makeMergeHeaderBag(JwtError, ErrorCode, ['alg', 'crit', 'b64']);

const assertHeaderStringOption = makeAssertHeaderString(JwtError, ErrorCode);

/**
 * @typedef {import('./internal/keys.js').KeyInput} KeyInput
 *
 * @typedef {Object} SignOptions
 * @property {string} alg
 * @property {string | number} [expiresIn]
 * @property {string | number} [notBefore]
 * @property {string} [issuer]
 * @property {string | string[]} [audience]
 * @property {string} [subject]
 * @property {true | { size?: number, encoding?: 'hex' | 'base64url' | 'base64' | 'crockford' | 'uuid' } | (() => string | Promise<string>)} [jwtId]  Leave it out for no `jti`. `size` is a positive integer of random bytes (default 16); `encoding` defaults to `'hex'`.
 * @property {string} [nonce]
 * @property {string} [typ]                                  Header `typ`. Default `'JWT'`. `'at+jwt'` for RFC 9068. A JWT always carries a `typ`; to sign a JWS without one, use `@exortek/jws`.
 * @property {string} [kid]
 * @property {Record<string, unknown> | null} [header]       Extra protected header members. `alg`, `crit` and `b64` are refused; `typ` / `kid` / `cty` must be strings.
 * @property {string[]} [crit]                               Critical header names (RFC 7515 §4.1.11); each must be a member of the header.
 * @property {boolean} [noTimestamp]
 * @property {boolean} [returnMetadata]
 *
 * @typedef {Object} SignResultMeta
 * @property {string} token
 * @property {string} [jti]
 * @property {Date} [expiresAt]
 * @property {Date} [issuedAt]
 * @property {string} alg
 * @property {string} [kid]
 */

/**
 * @param {Record<string, unknown>} payload
 * @param {KeyInput} key
 * @param {SignOptions} options
 * @returns {Promise<string | SignResultMeta>}
 */
export async function sign(payload, key, options) {
  assertObject(options, 'sign.options');
  if (!isObject(payload)) {
    throw new JwtError(ErrorCode.INVALID_PAYLOAD, 'sign: payload must be a JSON object');
  }
  assertNonEmptyString(options.alg, 'sign.options.alg');
  const alg = options.alg;
  if (alg === 'none') {
    throw new JwtError(
      ErrorCode.ALGORITHM_NONE_FORBIDDEN,
      'sign: alg "none" is refused unconditionally (RFC 8725 §3.1)',
    );
  }

  const meta = lookupAlg(alg);
  const keyObj = await normalizeKey(key, alg, 'sign');

  const claimSet = await injectClaims(payload, options);
  const header = _buildHeader(alg, options);
  assertCritSign(header.crit, header);

  const encHeader = _encodeJson(header, ErrorCode.INVALID_HEADER, 'header');
  const encPayload = _encodeJson(claimSet, ErrorCode.INVALID_PAYLOAD, 'payload');
  const signingInput = Buffer.from(`${encHeader}.${encPayload}`, 'utf8');
  let signature;
  try {
    signature = await meta.sign(keyObj, signingInput);
  } catch (err) {
    if (err instanceof JwtError) {
      throw err;
    }
    // node:crypto refuses some key / alg pairs only when signing (an
    // rsa-pss key under RS256); keep the package's error class.
    throw new JwtError(ErrorCode.INVALID_KEY, `sign: the key cannot sign with ${alg}`, { cause: err });
  }
  const encSig = b64uEncode(signature);

  const token = `${encHeader}.${encPayload}.${encSig}`;

  if (!options.returnMetadata) {
    return token;
  }

  /** @type {SignResultMeta} */
  const result = { token, alg };
  if (isString(header.kid)) {
    result.kid = header.kid;
  }
  if (isString(claimSet.jti)) {
    result.jti = claimSet.jti;
  }
  if (isNumber(claimSet.exp)) {
    result.expiresAt = new Date(claimSet.exp * 1000);
  }
  if (isNumber(claimSet.iat)) {
    result.issuedAt = new Date(claimSet.iat * 1000);
  }
  return result;
}

/**
 * `JSON.stringify` throws a `TypeError` on a BigInt or a cycle.
 *
 * @param {Record<string, unknown>} value
 * @param {string} code
 * @param {string} part
 * @returns {string}
 */
function _encodeJson(value, code, part) {
  try {
    return b64uEncodeJson(value);
  } catch (err) {
    throw new JwtError(code, `sign: ${part} cannot be serialised as JSON`, { cause: err });
  }
}

/**
 * @param {string} alg
 * @param {SignOptions} options
 * @returns {Record<string, unknown>}
 */
function _buildHeader(alg, options) {
  assertHeaderStringOption('typ', options.typ, 'sign');
  assertHeaderStringOption('kid', options.kid, 'sign');
  const header = mergeHeaderBag({ alg, typ: 'JWT' }, options.header, 'sign');
  // The top-level options win over the same members of `options.header`.
  if (options.typ !== undefined) {
    header.typ = options.typ;
  }
  if (options.kid !== undefined) {
    header.kid = options.kid;
  }
  if (options.crit !== undefined) {
    header.crit = isArray(options.crit) ? [...options.crit] : options.crit;
  }
  return header;
}
