/**
 * Compact JWE consumption — `decrypt(token, key, options)` (RFC 7516 §5.2).
 *
 * The accepted `alg` and `enc` values are a **mandatory allowlist**: a
 * token is never trusted to pick its own algorithms. `RSA1_5` cannot
 * appear because it has no registry entry. Every integrity failure —
 * bad tag, wrong key, tampered segment — collapses to a single
 * {@link ErrorCode.DECRYPTION_FAILED} so nothing leaks to an attacker.
 */

import { isString } from '@exortek/shared/predicates';
import { DEFAULT_MAX_TOKEN_SIZE, assertTokenSize } from '@exortek/shared/token-size';
import { lookup as lookupAlg } from './internal/algorithms.js';
import { lookup as lookupEnc } from './internal/encryptions.js';
import { unwrapCek } from './internal/keymgmt.js';
import { requireAllowlist } from './internal/allowlist.js';
import { resolveKey } from './internal/resolver.js';
import { contentDecrypt } from './internal/content.js';
import {
  assertHeaderObject,
  checkCrit,
  decodePlaintext,
  enforceExpiry,
  resolveClockTolerance,
} from './internal/common.js';
import { splitCompact } from './internal/compact.js';
import { decode as b64uDecode, decodeJson as b64uDecodeJson } from './internal/base64url.js';
import { assertObject } from './internal/guards.js';
import { JweError, ErrorCode } from './internal/errors.js';

/**
 * @typedef {import('./internal/keys.js').KeyInput} KeyInput
 * @typedef {import('./internal/resolver.js').DecryptKey} DecryptKey
 */

/**
 * @typedef {Object} DecryptOptions
 * @property {string[]} alg  Allowlist of accepted key-management algorithms
 *   (REQUIRED, non-empty). Omitting it raises {@link ErrorCode.MISSING_ALG_ALLOWLIST}.
 * @property {string[]} enc  Allowlist of accepted content-encryption
 *   algorithms (REQUIRED, non-empty).
 * @property {number} [maxTokenSize=8192]  Reject larger tokens with
 *   {@link ErrorCode.TOKEN_TOO_LARGE} before doing any crypto.
 * @property {string[]} [knownCriticalHeaders]  `crit` params this caller understands.
 * @property {number | string} [clockTolerance=0]  Leeway when enforcing `exp`: seconds, or a duration string like `"30s"`.
 */

/**
 * @typedef {Object} DecryptResult
 * @property {Record<string, unknown>} protectedHeader  only the integrity-protected header
 * @property {Record<string, unknown>} [unprotectedHeader]  JSON serialization: shared + per-recipient unprotected members
 * @property {Record<string, unknown>} header  The header the token was processed with. Compact: same object
 *   as `protectedHeader`. JSON serialization: the joint header, which includes unprotected members.
 * @property {string | undefined} kid  `header.kid`. In JSON serialization it may come from an unprotected
 *   header, so treat it as a hint.
 * @property {unknown} payload  Parsed JSON when the plaintext is JSON, else the raw `Buffer`.
 */

/**
 * Decrypt a compact JWE.
 *
 * @param {string} token
 * @param {DecryptKey} key  The recipient key — a private key / JWK for
 *   RSA-OAEP and ECDH-ES, symmetric key material for AES-KW and `dir`. Also
 *   accepted: an array of JWKs (matched on the token's `kid`), an array of
 *   `{ kid, key }` entries, or `(header) => key` (sync or async). A key that
 *   cannot be selected raises {@link ErrorCode.KEY_NOT_FOUND}.
 * @param {DecryptOptions} options
 * @returns {Promise<DecryptResult>}
 */
export async function decrypt(token, key, options) {
  assertObject(options, 'decrypt.options');
  resolveClockTolerance(options);
  const algAllowlist = requireAllowlist(options.alg, ErrorCode.MISSING_ALG_ALLOWLIST, 'alg', 'decrypt');
  const encAllowlist = requireAllowlist(options.enc, ErrorCode.MISSING_ENC_ALLOWLIST, 'enc', 'decrypt');

  assertTokenSize(
    token,
    options.maxTokenSize ?? DEFAULT_MAX_TOKEN_SIZE,
    (bytes, max) => new JweError(ErrorCode.TOKEN_TOO_LARGE, `token is ${bytes} bytes, over the ${max} limit.`),
  );

  const { encHeader, encKey, encIv, encCiphertext, encTag } = splitCompact(token);
  const header = assertHeaderObject(b64uDecodeJson(encHeader));

  if (!isString(header.alg) || !algAllowlist.includes(/** @type {string} */ (header.alg))) {
    throw new JweError(
      ErrorCode.ALGORITHM_MISMATCH,
      `token "alg" ${JSON.stringify(header.alg)} is not in the allowlist [${algAllowlist.join(', ')}].`,
    );
  }
  if (!isString(header.enc) || !encAllowlist.includes(/** @type {string} */ (header.enc))) {
    throw new JweError(
      ErrorCode.ENCRYPTION_MISMATCH,
      `token "enc" ${JSON.stringify(header.enc)} is not in the allowlist [${encAllowlist.join(', ')}].`,
    );
  }
  checkCrit(header, options);

  const alg = lookupAlg(/** @type {string} */ (header.alg));
  const enc = lookupEnc(/** @type {string} */ (header.enc));

  const encryptedKey = encKey === '' ? Buffer.alloc(0) : b64uDecode(encKey);
  const recipientKey = await resolveKey(key, header, alg.alg);
  const cek = unwrapCek(alg, enc, recipientKey, header, encryptedKey);

  const aad = Buffer.from(encHeader, 'ascii');
  const plaintext = contentDecrypt(enc, cek, b64uDecode(encIv), b64uDecode(encCiphertext), b64uDecode(encTag), aad);

  const payload = decodePlaintext(plaintext);
  enforceExpiry(payload, options);

  return { protectedHeader: header, header, payload, kid: /** @type {string | undefined} */ (header.kid) };
}
