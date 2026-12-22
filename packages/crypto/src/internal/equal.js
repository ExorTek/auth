import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { toBuffer } from './bytes.js';

/**
 * Timing-safe equality check for hash digests, tokens, MACs and any other
 * secret-comparable bytes. Exported as `compare` from the hash module and as
 * `binary.equal`.
 *
 * Wraps `crypto.timingSafeEqual` so that comparison runtime is independent
 * of matching-prefix length — closes the classic side-channel where a
 * naive `===` reveals character positions to an attacker measuring
 * response time.
 *
 * Accepts strings or Buffers/Uint8Arrays; strings are compared byte-by-byte
 * in UTF-8. Inputs of different lengths give `false`, after one constant-time
 * comparison has run anyway, so the length check does not return early.
 *
 * @param {string | Buffer | Uint8Array} a
 * @param {string | Buffer | Uint8Array} b
 * @returns {boolean}
 * @throws {CryptoError} With code `INVALID_ARGUMENT` if either input is neither
 *                       a string nor a Buffer/Uint8Array.
 *
 * @example
 * // HMAC verification:
 * if (!compare(receivedSig, hmac(payload, key))) throw new Error('bad signature')
 */
export function equal(a, b) {
  return timingSafeEqual(toBuffer(a, 'a'), toBuffer(b, 'b'));
}
