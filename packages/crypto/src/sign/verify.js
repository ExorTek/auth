import crypto from 'node:crypto';
import { assertBytesOrString, assertEncoding, assertObject } from '../internal/guards.js';
import { assertKeyObject } from '../internal/key-object.js';
import { toBuffer } from '../internal/bytes.js';
import { decodeStrict } from '../internal/strict-decode.js';
import { resolveSpec, keyInput as toKeyInput, assertKeyMatchesSpec } from './algorithms.js';
import { isString } from '@exortek/shared/predicates';

/**
 * @typedef {import('node:crypto').KeyObject} KeyObject
 * @typedef {import('./algorithms.js').SignAlgorithm} SignAlgorithm
 */

/**
 * @typedef {object} VerifyOptions
 * @property {SignAlgorithm}                              algo       Required. Must match the algorithm used at sign time.
 * @property {'hex' | 'base64' | 'base64url'}             [encoding] Encoding of `signature` when it is a string.
 *                                                                   Ignored when a Buffer is passed.
 */

/**
 * Verify an asymmetric signature over `data`.
 *
 * Returns a boolean — a mismatched signature, wrong key, wrong algorithm
 * or tampered data all resolve to `false` without throwing. Only argument
 * or key type errors raise `CryptoError`.
 *
 * @param {string | Buffer | Uint8Array} data       Bytes that were signed.
 * @param {string | Buffer | Uint8Array} signature  Signature to verify. Strings
 *                                                  are decoded per `options.encoding`
 *                                                  (default `'base64url'`).
 * @param {KeyObject}                    publicKey  Public KeyObject matched to `algo`.
 * @param {VerifyOptions}                options
 * @returns {boolean}
 * @throws {CryptoError} With code:
 *   - `INVALID_ARGUMENT` if `data`, `signature` or `options` are missing / wrong type
 *   - `INVALID_KEY` if `publicKey` is not a public KeyObject
 *   - `UNSUPPORTED_ALGORITHM` if `options.algo` is not recognised
 *
 * @example
 * const ok = verify('claim=1', sig, publicKey, { algo: 'es256' })
 * if (!ok) throw new Error('bad signature')
 */
export function verify(data, signature, publicKey, options) {
  assertBytesOrString(data, 'data');
  assertObject(options, 'options');
  const spec = resolveSpec(options);
  assertKeyObject(publicKey, 'public', 'publicKey');
  assertKeyMatchesSpec(publicKey, spec, options.algo, 'publicKey');

  const encoding = options.encoding ?? 'base64url';
  if (isString(signature)) {
    assertEncoding(encoding, 'options.encoding', { allowBuffer: false });
  }
  const sigBuf = decodeStrict(signature, 'signature', encoding);

  const dataBuf = toBuffer(data, 'data');
  const keyInput = toKeyInput(publicKey, spec);

  // Not the canonical spelling of any signature (junk, whitespace, wrong alphabet).
  if (sigBuf === null) {
    return false;
  }

  try {
    return crypto.verify(spec.hash, dataBuf, keyInput, sigBuf);
  } catch {
    // Node throws on malformed ASN.1 signatures — semantically that's just
    // "invalid signature", not a programmer error, so we swallow and return false.
    return false;
  }
}
