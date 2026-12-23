import { generateKey, generateKeyPair } from './generate.js';
import { encryptSymmetric, decryptSymmetric, encryptToString, decryptFromString } from './symmetric.js';
import { encryptAsymmetric, decryptAsymmetric } from './asymmetric.js';
import { encryptHybrid, decryptHybrid } from './hybrid.js';
import { deriveSharedSecret } from './derive.js';
import { encryptWithPassphrase, decryptWithPassphrase } from './passphrase.js';
import { seal, unseal, clearSealKeyCache } from './seal.js';
import { SYMMETRIC_ALGOS, ASYMMETRIC_ALGOS, KEY_AGREEMENT_ALGOS } from './algorithms.js';
import { encrypt, decrypt } from './polymorphic.js';

/**
 * Namespace object grouping every cipher primitive under a single import.
 *
 * @example
 * import { cipher } from '@exortek/crypto/cipher'
 *
 * // Symmetric with a KeyObject
 * const key = await cipher.generateKey()
 * const { ciphertext, iv, tag } = cipher.encryptSymmetric('data', key)
 *
 * // Password-Based Encryption — no key management
 * const token = await cipher.encryptWithPassphrase('data', 'my-passphrase')
 * const plain = await cipher.decryptWithPassphrase(token, 'my-passphrase')
 *
 * // Asymmetric (RSA-OAEP) / Hybrid / Key agreement — as documented in
 * // the module JSDoc for each function.
 */
export const cipher = Object.freeze({
  generateKey,
  generateKeyPair,
  encrypt,
  decrypt,
  encryptSymmetric,
  decryptSymmetric,
  encryptAsymmetric,
  decryptAsymmetric,
  encryptToString,
  decryptFromString,
  encryptHybrid,
  decryptHybrid,
  encryptWithPassphrase,
  decryptWithPassphrase,
  deriveSharedSecret,
  seal,
  unseal,
  clearSealKeyCache,
  SYMMETRIC_ALGOS,
  ASYMMETRIC_ALGOS,
  KEY_AGREEMENT_ALGOS,
});

export {
  generateKey,
  generateKeyPair,
  encryptSymmetric,
  decryptSymmetric,
  encryptAsymmetric,
  decryptAsymmetric,
  encryptToString,
  decryptFromString,
  encryptHybrid,
  decryptHybrid,
  encryptWithPassphrase,
  decryptWithPassphrase,
  deriveSharedSecret,
  seal,
  unseal,
  clearSealKeyCache,
  SYMMETRIC_ALGOS,
  ASYMMETRIC_ALGOS,
  KEY_AGREEMENT_ALGOS,
};
