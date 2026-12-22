/**
 * The output tail shared by digests, MACs, KDFs, signatures and thumbprints.
 *
 * @param {Buffer} buf
 * @param {'hex' | 'base64' | 'base64url' | 'buffer'} encoding  Already validated.
 * @returns {string | Buffer}
 */
export function encodeOutput(buf, encoding) {
  return encoding === 'buffer' ? buf : buf.toString(encoding);
}
