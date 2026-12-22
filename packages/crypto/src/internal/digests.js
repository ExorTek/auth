/** The SHA-2 digests accepted by the KDFs, signed values and thumbprints. */
export const SHA2_DIGESTS = /** @type {const} */ (['sha256', 'sha384', 'sha512']);
const _SHA2 = new Set(SHA2_DIGESTS);

/**
 * @param {unknown} value
 * @returns {boolean}
 */
export function isSha2Digest(value) {
  return _SHA2.has(/** @type {any} */ (value));
}
