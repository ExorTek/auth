/**
 * Algorithm resolution and per-algorithm constraints shared by the symmetric
 * encrypt / decrypt surfaces.
 */

import { CryptoError, ErrorCode } from '../errors.js';
import { invalidArgument, unsupportedAlgorithm } from './guards.js';
import { SYMMETRIC, SYMMETRIC_ALGOS } from '../cipher/algorithms.js';
import { lookupOwn } from '@exortek/shared/lookup-own';

/** @typedef {import('../cipher/algorithms.js').SymmetricAlgorithm} SymmetricAlgorithm */

/**
 * Resolve `options.algo` to its registry entry.
 *
 * @param {{ algo?: SymmetricAlgorithm }} [options]
 * @returns {{ algo: SymmetricAlgorithm, spec: typeof SYMMETRIC[SymmetricAlgorithm] }}
 */
export function resolveSymmetric(options) {
  const algo = options?.algo ?? 'aes-256-gcm';
  const spec = lookupOwn(SYMMETRIC, algo);
  if (!spec) {
    throw unsupportedAlgorithm(
      `options.algo ${JSON.stringify(algo)} is not a supported symmetric algorithm. Expected one of: ${SYMMETRIC_ALGOS.join(', ')}. Prefer aes-256-gcm or chacha20-poly1305 (both AEAD).`,
    );
  }
  return { algo, spec };
}

/**
 * AAD is only bound by an AEAD mode. CBC-HMAC authenticates iv and
 * ciphertext but has no AAD input, so an `aad` there would be silently
 * ignored — the caller would believe the ciphertext is tied to a context
 * it is not tied to.
 *
 * @param {{ algo: string, spec: { mode: string } }} spec
 */
export function assertAadSupported(spec) {
  if (spec.spec.mode !== 'aead') {
    throw invalidArgument(`options.aad is only supported by AEAD algorithms; ${spec.algo} cannot authenticate it`);
  }
}

/**
 * The key must be exactly the size the algorithm needs; otherwise node:crypto
 * throws a raw `RangeError` that carries no library code.
 *
 * @param {import('node:crypto').KeyObject} key
 * @param {{ algo: string, spec: { keyLength: number } }} spec
 */
export function assertKeyLength(key, spec) {
  if (key.symmetricKeySize !== spec.spec.keyLength) {
    throw new CryptoError(
      ErrorCode.INVALID_KEY,
      `symmetric key must be ${spec.spec.keyLength} bytes for ${spec.algo}; got ${key.symmetricKeySize}`,
    );
  }
}
