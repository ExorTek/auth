/** The SHA-2 digests accepted by the KDFs, signed values and thumbprints. */
export const SHA2_DIGESTS = /** @type {const} */ (['sha256', 'sha384', 'sha512']);
const _SHA2 = new Set(SHA2_DIGESTS);

/** Output length in bytes of each SHA-2 digest in {@link SHA2_DIGESTS}. */
export const SHA2_BYTES = Object.freeze({ sha256: 32, sha384: 48, sha512: 64 });

/**
 * @param {unknown} value
 * @returns {boolean}
 */
export function isSha2Digest(value) {
  return _SHA2.has(/** @type {any} */ (value));
}
