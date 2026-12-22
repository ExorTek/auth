import crypto from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';
import { assertBytesOrString, assertEncoding, assertObject } from '../internal/guards.js';
import { toBuffer } from '../internal/bytes.js';
import { assertKeyMatchesSpec, keyInput as toKeyInput, resolveSpec } from './algorithms.js';
import { assertKeyObject } from '../internal/key-object.js';
import { encodeOutput } from '../internal/output.js';

/**
 * @typedef {import('node:crypto').KeyObject} KeyObject
 * @typedef {import('./algorithms.js').SignAlgorithm} SignAlgorithm
 */

/**
 * @typedef {object} SignOptions
 * @property {SignAlgorithm} algo   One of `SIGN_ALGOS`. Required.
 * @property {'hex' | 'base64' | 'base64url' | 'buffer'} [encoding='buffer']
 *                                  Output signature encoding.
 */

/**
 * Compute an asymmetric signature over `data`.
 *
 * Supports the full JOSE-standard family:
 *
 *   - `rs256`/`rs384`/`rs512` — RSASSA-PKCS1-v1_5 with SHA-2 (legacy JWT default)
 *   - `ps256`/`ps384`/`ps512` — RSASSA-PSS with SHA-2 (modern RSA choice)
 *   - `es256`/`es384`/`es512` — ECDSA on P-256/P-384/P-521 with SHA-2
 *   - `eddsa` — Ed25519 (Edwards-curve DSA, no external hash)
 *
 * The key must be a private KeyObject matched to the algorithm's key type;
 * generate one with {@link generateSignKeyPair}. For JWT/JWS interop the
 * algorithm name maps 1:1 to the JOSE `alg` header value (`RS256` etc.),
 * but the library uses lowercase to stay consistent with the rest of the
 * `@exortek/crypto` surface.
 *
 * @param {string | Buffer | Uint8Array} data       Bytes to sign.
 * @param {KeyObject}                    privateKey Private KeyObject.
 * @param {SignOptions}                  options
 * @returns {string | Buffer}   Signature (raw bytes by default).
 * @throws {CryptoError} With code:
 *   - `INVALID_ARGUMENT` if `data` or `options` are missing / wrong type
 *   - `INVALID_KEY` if `privateKey` is not a private KeyObject
 *   - `UNSUPPORTED_ALGORITHM` if `options.algo` is not in `SIGN_ALGOS`
 *
 * @example
 * const { publicKey, privateKey } = await generateSignKeyPair('es256')
 * const sig = sign('claim=1', privateKey, { algo: 'es256' })
 * // → Buffer<...>
 *
 * @example
 * // Base64url encoded for JWS-style transport:
 * const sigStr = sign(header + '.' + payload, sk, { algo: 'ps256', encoding: 'base64url' })
 */
export function sign(data, privateKey, options) {
  assertBytesOrString(data, 'data');
  assertObject(options, 'options');
  const spec = resolveSpec(options);
  assertKeyObject(privateKey, 'private', 'privateKey');
  assertKeyMatchesSpec(privateKey, spec, options.algo, 'privateKey');

  const encoding = options.encoding ?? 'buffer';
  assertEncoding(encoding, 'options.encoding');

  const dataBuf = toBuffer(data, 'data');
  const keyInput = toKeyInput(privateKey, spec);

  let signature;
  try {
    signature = crypto.sign(spec.hash, dataBuf, keyInput);
  } catch (err) {
    // The key passed the type/curve/size binding but OpenSSL still refuses it,
    // e.g. an RSA-PSS key whose own parameters restrict it to another digest.
    throw new CryptoError(
      ErrorCode.INVALID_KEY,
      `privateKey cannot sign with algo '${options.algo}': ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
  return encodeOutput(signature, encoding);
}
