/**
 * JWT verification (RFC 7519 + RFC 8725). Signature check + full claims
 * validation (`exp`, `nbf`, `iat`, `iss`, `aud`, `sub`, `nonce`, `typ`,
 * `maxAge`, `requiredClaims`, `requiredScopes`).
 *
 * `alg` allowlist is **mandatory**. `alg: 'none'` is refused. `peek`
 * exposes a signature-verified payload without any claim checks — for
 * audit / logging where you need identity before token-lifecycle
 * logic. Never gate authorisation on `peek`.
 */

import { isObject } from '@exortek/shared/predicates';
import { DEFAULT_MAX_TOKEN_SIZE, assertTokenSize } from '@exortek/shared/token-size';

import { JwtError, ErrorCode } from './internal/errors.js';
import { assertNonNegativeInt, toStringList } from './internal/guards.js';
import { lookup as lookupAlg } from './internal/algorithms.js';
import { assertVerifySide as assertCritVerify } from './internal/crit.js';
import { decode as b64uDecode, decodeJson as b64uDecodeJson } from './internal/base64url.js';
import { resolveKey } from './internal/resolver.js';
import { splitCompact } from './internal/compact.js';
import { requireAllowlist, assertHeaderShape, assertAlgAllowed } from './internal/allowlist.js';
import { validateClaims } from './claims.js';

/**
 * @typedef {import('./internal/keys.js').KeyInput} KeyInput
 * @typedef {import('./internal/resolver.js').KeyResolverFn} KeyResolverFn
 * @typedef {import('./claims.js').ClaimsOptions} ClaimsOptions
 *
 * @typedef {ClaimsOptions & {
 *   alg: string[],
 *   knownCriticalHeaders?: Iterable<string>,
 *   maxTokenSize?: number,
 * }} VerifyOptions
 *
 * @typedef {Object} VerifyResult
 * @property {Record<string, unknown>} header
 * @property {Record<string, unknown>} payload
 * @property {string | undefined} kid
 */

/**
 * @param {string} token
 * @param {KeyInput | KeyInput[] | KeyResolverFn} keyish
 * @param {VerifyOptions} options
 * @returns {Promise<VerifyResult>}
 */
export async function verify(token, keyish, options) {
  const { header, payload, kid } = await _verifySignature(token, keyish, options);
  await validateClaims(payload, header, options);
  return { header, payload, kid };
}

/**
 * Verify the signature but **skip claim validation**. Use for audit
 * paths where you need a trustworthy identity even from an expired
 * token. Never gate authorisation on this — use `verify` for that.
 *
 * @param {string} token
 * @param {KeyInput | KeyInput[] | KeyResolverFn} keyish
 * @param {Pick<VerifyOptions, 'alg' | 'knownCriticalHeaders' | 'maxTokenSize'>} options
 * @returns {Promise<VerifyResult>}
 */
export async function peek(token, keyish, options) {
  return _verifySignature(token, keyish, /** @type {VerifyOptions} */ (options));
}

/**
 * Shared signature-verification path used by both `verify` and `peek`.
 * Returns the parsed header + payload + kid on success without running
 * any claim checks.
 *
 * @param {string} token
 * @param {KeyInput | KeyInput[] | KeyResolverFn} keyish
 * @param {VerifyOptions} options
 * @returns {Promise<VerifyResult>}
 */
async function _verifySignature(token, keyish, options) {
  const allowlist = requireAllowlist(options, 'verify', ' (e.g. { alg: ["ES256"] })');
  const maxTokenSize = options.maxTokenSize === undefined ? DEFAULT_MAX_TOKEN_SIZE : options.maxTokenSize;
  assertNonNegativeInt(maxTokenSize, 'verify.options.maxTokenSize');
  const knownCritical =
    options.knownCriticalHeaders === undefined
      ? undefined
      : toStringList(options.knownCriticalHeaders, 'verify.options.knownCriticalHeaders');
  assertTokenSize(token, maxTokenSize, tokenTooLarge);

  const { encHeader, encPayload, encSig } = splitCompact(token);
  const header = /** @type {Record<string, unknown>} */ (b64uDecodeJson(encHeader, 'header'));
  assertHeaderShape(header, 'verify');

  const alg = /** @type {string} */ (header.alg);
  assertAlgAllowed(alg, allowlist);

  assertCritVerify(header.crit, header, knownCritical);

  const meta = lookupAlg(alg);
  const keyObj = await resolveKey(keyish, header, alg);

  const signingInput = Buffer.from(`${encHeader}.${encPayload}`, 'utf8');
  const signature = b64uDecode(encSig);

  const ok = await meta.verify(keyObj, signingInput, signature);
  if (!ok) {
    throw new JwtError(ErrorCode.INVALID_SIGNATURE, `verify: signature does not match (alg=${alg})`);
  }

  const payload = /** @type {Record<string, unknown>} */ (b64uDecodeJson(encPayload, 'payload'));
  if (!isObject(payload)) {
    throw new JwtError(ErrorCode.INVALID_PAYLOAD, 'verify: JWT payload must be a JSON object');
  }
  return { header, payload, kid: /** @type {string | undefined} */ (header.kid) };
}

/**
 * @param {number} bytes
 * @param {number} max
 */
const tokenTooLarge = (bytes, max) =>
  new JwtError(ErrorCode.TOKEN_TOO_LARGE, `verify: token is ${bytes} bytes, exceeds maxTokenSize=${max}`);
