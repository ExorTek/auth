import crypto from 'node:crypto';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { assertBytesOrString, assertEncoding } from '../internal/guards.js';
import { assertNonEmptyKey, toBuffer } from '../internal/bytes.js';
import { decodeStrict } from '../internal/strict-decode.js';
import { resolveHashOptions } from '../internal/hash-options.js';
import { isString } from '@exortek/shared/predicates';

/**
 * One-shot HMAC verification — compute the HMAC of `data` under `secret`
 * and compare it timing-safely to `expected`. Returns a boolean.
 *
 * The convenience helper for webhook signature verification (Stripe,
 * GitHub, Slack, Twilio, Vercel — all use the same "HMAC-SHA256 the body,
 * ship the hex digest in a header" scheme). Replaces the two-line
 * `hmac(...) + compare(...)` idiom with a single call and closes off the
 * classic pitfall of using `===` on the comparison.
 *
 * `expected` is decoded per `options.encoding` (default `'hex'`) — pass a
 * Buffer if the signature is already bytes. A string must use the canonical
 * spelling (lower-case hex, padded base64, unpadded base64url): upper-case
 * hex or unpadded base64 returns `false`. For a provider that sends either,
 * decode it to a Buffer first, e.g. `encode.hex.decode(sig, { loose: true })`.
 *
 * @param {string | Buffer | Uint8Array} data      Raw payload that was signed.
 * @param {string | Buffer | Uint8Array} expected  Signature to check against.
 * @param {string | Buffer | Uint8Array} secret    HMAC key.
 * @param {import('../internal/hash-options.js').HashOptions} [options]  `hash` (default sha256),
 *                                                     `encoding` for interpreting
 *                                                     a string `expected` (default 'hex').
 * @returns {boolean}
 * @throws {CryptoError} `INVALID_ARGUMENT` on invalid input types or an empty `secret`;
 *                       `UNSUPPORTED_ALGORITHM` if `options.hash` is unknown.
 *
 * @example
 * // Express webhook handler:
 * app.post('/webhook', (req, res) => {
 *   const sig = req.headers['x-signature']
 *   if (!verifyHmac(req.rawBody, sig, process.env.WEBHOOK_SECRET)) {
 *     return res.status(401).end()
 *   }
 *   // ... process event ...
 * })
 */
export function verifyHmac(data, expected, secret, options) {
  assertBytesOrString(data, 'data');
  assertBytesOrString(secret, 'secret');
  assertNonEmptyKey(secret, 'secret');
  const { hash } = resolveHashOptions(options);

  const expectedBuf = _toExpectedBuffer(expected, options);
  if (expectedBuf === null) {
    return false;
  }
  const actualBuf = crypto.createHmac(hash, secret).update(toBuffer(data, 'data')).digest();
  return timingSafeEqual(expectedBuf, actualBuf);
}

/**
 * @private
 * @param {unknown} value
 * @param {import('../internal/hash-options.js').HashOptions} [options]
 */
function _toExpectedBuffer(value, options) {
  const encoding = options?.encoding ?? 'hex';
  if (isString(value)) {
    assertEncoding(encoding, 'options.encoding', { allowBuffer: false });
  }
  return decodeStrict(value, 'expected', /** @type {'hex' | 'base64' | 'base64url'} */ (encoding));
}
