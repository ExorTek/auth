import crypto from 'node:crypto';

/** AES-256-GCM with a 96-bit random IV and a 128-bit tag. */
export const GCM_IV_BYTES = 12;
export const GCM_TAG_BYTES = 16;

/**
 * @param {Buffer | import('node:crypto').KeyObject} key  32 bytes.
 * @param {Buffer} iv          {@link GCM_IV_BYTES} fresh random bytes.
 * @param {Buffer} plaintext
 * @param {Buffer} [aad]
 * @returns {{ ciphertext: Buffer, tag: Buffer }}
 */
export function gcmEncrypt(key, iv, plaintext, aad) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad !== undefined) {
    cipher.setAAD(aad);
  }
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext, tag: cipher.getAuthTag() };
}

/**
 * Throws the raw `node:crypto` error on authentication failure, so each caller
 * maps it to its own error code.
 *
 * @param {Buffer | import('node:crypto').KeyObject} key
 * @param {Buffer | Uint8Array} iv
 * @param {Buffer | Uint8Array} ciphertext
 * @param {Buffer | Uint8Array} tag
 * @param {Buffer} [aad]
 * @returns {Buffer}
 */
export function gcmDecrypt(key, iv, ciphertext, tag, aad) {
  // Pinned: GCM otherwise verifies a truncated tag.
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: GCM_TAG_BYTES });
  if (aad !== undefined) {
    decipher.setAAD(aad);
  }
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
