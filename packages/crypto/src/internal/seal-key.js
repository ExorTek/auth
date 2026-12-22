/**
 * Secret / context checks and the HKDF key derivation behind `seal` / `unseal`.
 */

import crypto from 'node:crypto';
import { assertBytesOrString, invalidArgument } from './guards.js';
import { hkdf } from '../kdf/hkdf.js';
import { toBuffer } from './bytes.js';
import { describeValue } from './describe.js';
import { isString, isUndefined } from '@exortek/shared/predicates';

/** Token format version; also the HKDF salt. */
export const VERSION = 0x01;
const HKDF_INFO = Buffer.from('exortek-crypto-seal-v1', 'utf8');

const MIN_SECRET_BYTES = 32;

/**
 * A seal secret is the HKDF input key: an empty string or a short
 * password-like value gives no real protection (`seal(x, '')` used to
 * work). Require at least 32 bytes — `crypto.randomBytes(32)` or 32+
 * characters of a high-entropy string.
 *
 * @param {unknown} secret
 */
export function assertSealSecret(secret) {
  assertBytesOrString(secret, 'secret');
  const length = isString(secret) ? Buffer.byteLength(secret, 'utf8') : /** @type {Uint8Array} */ (secret).length;
  if (length < MIN_SECRET_BYTES) {
    throw invalidArgument(
      `secret must be at least ${MIN_SECRET_BYTES} bytes; got ${length}. Generate one with crypto.randomBytes(32).`,
    );
  }
}

// HKDF result cache. seal/unseal run on the hot path (every session
// verify), and the secret → key derivation is fully deterministic, so
// re-deriving per call is pure waste. Byte secrets are keyed by a SHA-256 of
// their current contents, never by object identity: a Buffer can be mutated
// (e.g. zeroized) after the fact, and must then miss the cache.
const KEY_CACHE_MAX = 8;
/** @type {Map<string, Buffer>} */
const _keyCache = new Map();

const MAX_CONTEXT_BYTES = 128;

/**
 * @param {unknown} context
 * @returns {string | undefined}
 */
export function assertContext(context) {
  if (isUndefined(context)) {
    return undefined;
  }
  if (
    !isString(context) ||
    Buffer.byteLength(context, 'utf8') < 1 ||
    Buffer.byteLength(context, 'utf8') > MAX_CONTEXT_BYTES
  ) {
    throw invalidArgument(
      `options.context must be a string of 1-${MAX_CONTEXT_BYTES} bytes (one label per flow, e.g. 'pw-reset'); got ${describeValue(context)}`,
    );
  }
  return context;
}

/**
 * @param {string | Buffer | Uint8Array} secret
 * @param {string | undefined} context
 * @returns {Buffer}
 */
export function deriveKey(secret, context) {
  const id = isString(secret) ? `s:${secret}` : `b:${crypto.hash('sha256', secret)}`;
  // Length-prefixed context keeps (secret, context) pairs unambiguous.
  const cacheKey = context === undefined ? `n:${id}` : `c:${context.length}:${context}:${id}`;
  const hit = _keyCache.get(cacheKey);
  if (hit) {
    return hit;
  }
  const key = /** @type {Buffer} */ (
    hkdf(toBuffer(secret, 'secret'), {
      salt: Buffer.of(VERSION),
      info: context === undefined ? HKDF_INFO : Buffer.concat([HKDF_INFO, Buffer.of(0), Buffer.from(context, 'utf8')]),
      length: 32,
      hash: 'sha256',
    })
  );
  if (_keyCache.size >= KEY_CACHE_MAX) {
    // Drop the oldest entry — realistic deployments hold 1-3 secrets
    // (current + rotation tail), so eviction is a safety valve, not a
    // steady-state path.
    _keyCache.delete(/** @type {string} */ (_keyCache.keys().next().value));
  }
  _keyCache.set(cacheKey, key);
  return key;
}
