/**
 * Compact JWE consumption — `decrypt(token, key, options)` (RFC 7516 §5.2).
 *
 * The accepted `alg` and `enc` values are a **mandatory allowlist**: a
 * token is never trusted to pick its own algorithms. `RSA1_5` cannot
 * appear because it has no registry entry. Every integrity failure —
 * bad tag, wrong key, tampered segment — collapses to a single
 * {@link ErrorCode.DECRYPTION_FAILED} so nothing leaks to an attacker.
 */

import { DEFAULT_MAX_TOKEN_SIZE, assertTokenSize } from '@exortek/shared/token-size';
import { lookup as lookupAlg } from './internal/algorithms.js';
import { lookup as lookupEnc } from './internal/encryptions.js';
import { unwrapCek } from './internal/keymgmt.js';
import { assertAllowed, requireAllowlist } from './internal/allowlist.js';
import { resolveKey } from './internal/resolver.js';
import { contentDecrypt } from './internal/content.js';
import {
  assertHeaderKid,
  assertHeaderObject,
  assertKnownCriticalHeaders,
  checkCrit,
  decodePlaintext,
  enforceExpiry,
  readLimit,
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
 * @property {Iterable<string>} [knownCriticalHeaders]  Extra `crit` names this caller is prepared to process.
 * @property {number | string} [clockTolerance=0]  Leeway when enforcing `exp` and `nbf`: seconds, or a duration string like `"30s"`.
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
 * @property {Buffer} [aad]  JSON serialization only: the JWE AAD the tag authenticated, decoded. Read the
 *   AAD from here, never from the `aad` member of the object you received.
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
  const maxTokenSize = readLimit(options, 'maxTokenSize', DEFAULT_MAX_TOKEN_SIZE, 'decrypt');
  const knownCritical = assertKnownCriticalHeaders(options.knownCriticalHeaders, 'decrypt');
  const algAllowlist = requireAllowlist(options.alg, ErrorCode.MISSING_ALG_ALLOWLIST, 'alg', 'decrypt');
  const encAllowlist = requireAllowlist(options.enc, ErrorCode.MISSING_ENC_ALLOWLIST, 'enc', 'decrypt');

  assertTokenSize(
    token,
    maxTokenSize,
    (bytes, max) => new JweError(ErrorCode.TOKEN_TOO_LARGE, `token is ${bytes} bytes, over the ${max} limit.`),
  );

  const { encHeader, encKey, encIv, encCiphertext, encTag } = splitCompact(token);
  const header = assertHeaderObject(b64uDecodeJson(encHeader));
  assertHeaderKid(header);

  assertAllowed(header, algAllowlist, encAllowlist, 'token');
  checkCrit(header, knownCritical);

  const alg = lookupAlg(/** @type {string} */ (header.alg));
  const enc = lookupEnc(/** @type {string} */ (header.enc));

  const encryptedKey = encKey === '' ? Buffer.alloc(0) : b64uDecode(encKey);
  const recipientKey = await resolveKey(key, header, alg.alg);
  const cek = unwrapCek(alg, enc, recipientKey, header, encryptedKey);

  // `encHeader` passed the strict base64url decoder above, so it is ASCII.
  const aad = Buffer.from(encHeader, 'utf8');
  const plaintext = contentDecrypt(enc, cek, b64uDecode(encIv), b64uDecode(encCiphertext), b64uDecode(encTag), aad);

  const payload = decodePlaintext(plaintext);
  enforceExpiry(payload, options);

  return { protectedHeader: header, header, payload, kid: /** @type {string | undefined} */ (header.kid) };
}
