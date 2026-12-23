/**
 * Key management — the JWE `alg` step. Produces the Content Encryption
 * Key (CEK) and the JWE Encrypted Key segment on encrypt, and recovers
 * the CEK on decrypt, dispatching on the algorithm family:
 *
 *   - `dir`     (§4.5) — the caller's symmetric key *is* the CEK; no wrap.
 *   - AES-KW    (§4.4) — random CEK wrapped under the KEK via RFC 3394.
 *   - RSA-OAEP  (§4.3) — random CEK wrapped with the recipient's RSA key.
 *   - ECDH-ES   (§4.6) — ephemeral-static ECDH + Concat KDF; either the
 *     derived key is the CEK (`ECDH-ES`) or it is a KEK that wraps a
 *     random CEK (`ECDH-ES+A*KW`). The ephemeral public key travels in
 *     the protected header as `epk`.
 */

import { optionalBytes } from './bytes.js';
import {
  randomBytes,
  generateKeyPairSync,
  diffieHellman,
  publicEncrypt,
  privateDecrypt,
  createPublicKey,
  constants,
} from 'node:crypto';
import { isObject } from '@exortek/shared/predicates';
import { aesKeyWrap, aesKeyUnwrap } from './keywrap.js';
import { concatKdf } from './concatkdf.js';
import {
  normalizeSymmetric,
  normalizePublicKey,
  normalizePrivateKey,
  assertRsaPublicKey,
  assertJwkUsage,
} from './keys.js';
import { encode as b64uEncode, decode as b64uDecode } from './base64url.js';
import { EC_CURVES as ALL_EC_CURVES } from '@exortek/shared/curves';
import { JweError, ErrorCode, decryptionFailed } from './errors.js';

/** @typedef {import('./algorithms.js').KeyManagementDescriptor} AlgDescriptor */
/** @typedef {import('./encryptions.js').ContentEncryptionDescriptor} EncDescriptor */
/** @typedef {import('./keys.js').KeyInput} KeyInput */

/**
 * The key-agreement curves ECDH-ES is registered for: P-256, P-384, P-521
 * (RFC 7518 §4.6) and X25519, X448 (RFC 8037 §3.2). secp256k1 is not one
 * of them. Both directions use this one predicate, so the package never
 * accepts a token it would refuse to produce.
 */
/** @type {Set<string>} */
const ECDH_EC_CURVES = new Set([ALL_EC_CURVES['P-256'], ALL_EC_CURVES['P-384'], ALL_EC_CURVES['P-521']]);

/**
 * The ECDH-ES curve of `key`, as `generateKeyPairSync` arguments, or throw
 * INVALID_KEY for any other key type or curve.
 *
 * @param {import('node:crypto').KeyObject} key
 * @returns {{ type: 'ec', options: { namedCurve: string } } | { type: 'x25519' | 'x448', options: {} }}
 */
function ecdhCurve(key) {
  const type = key.asymmetricKeyType;
  if (type === 'ec') {
    const namedCurve = /** @type {string | undefined} */ (key.asymmetricKeyDetails?.namedCurve);
    if (namedCurve !== undefined && ECDH_EC_CURVES.has(namedCurve)) {
      return { type: 'ec', options: { namedCurve } };
    }
  } else if (type === 'x25519' || type === 'x448') {
    return { type, options: {} };
  }
  const detail = type === 'ec' ? `ec/${key.asymmetricKeyDetails?.namedCurve}` : String(type);
  throw new JweError(ErrorCode.INVALID_KEY, `ECDH-ES needs an EC (P-256/384/521), X25519 or X448 key, got ${detail}.`);
}

/**
 * The wrap output: the CEK plus the Encrypted Key segment and any
 * header parameters the key-management step contributes (e.g. `epk`).
 *
 * @typedef {Object} WrapResult
 * @property {Buffer} cek
 * @property {Buffer} encryptedKey
 * @property {Record<string, unknown>} header
 */

/**
 * Derive the CEK and Encrypted Key for one recipient.
 *
 * @param {AlgDescriptor} alg
 * @param {EncDescriptor} enc
 * @param {KeyInput} key
 * @param {{ apu?: unknown, apv?: unknown }} [options]
 * @param {Buffer} [sharedCek]  A CEK fixed by the caller (JSON multi-recipient).
 *   Not permitted for `dir` / bare `ECDH-ES`, which determine the CEK themselves.
 * @returns {WrapResult}
 */
export function wrapCek(alg, enc, key, options = {}, sharedCek) {
  assertJwkUsage(key, alg, 'encrypt');
  switch (alg.kind) {
    case 'dir': {
      if (sharedCek) {
        throw sharedCekUnsupported(alg.alg);
      }
      return { cek: normalizeSymmetric(key, enc.cekBytes, alg.alg), encryptedKey: EMPTY, header: {} };
    }
    case 'aeskw': {
      const kek = normalizeSymmetric(key, /** @type {number} */ (alg.bits) / 8, alg.alg);
      const cek = sharedCek ?? randomBytes(enc.cekBytes);
      return { cek, encryptedKey: aesKeyWrap(kek, cek), header: {} };
    }
    case 'rsa': {
      const publicKey = normalizePublicKey(key);
      assertRsaPublicKey(publicKey);
      const cek = sharedCek ?? randomBytes(enc.cekBytes);
      const encryptedKey = publicEncrypt(
        { key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: alg.hash },
        cek,
      );
      return { cek, encryptedKey, header: {} };
    }
    case 'ecdh': {
      const recipient = normalizePublicKey(key);
      const apu = optionalBytes(options.apu, 'apu');
      const apv = optionalBytes(options.apv, 'apv');
      const { z, epk } = ecdhAgreeSender(recipient);
      const header = /** @type {Record<string, unknown>} */ ({ epk });
      if (apu.length) {
        header.apu = b64uEncode(apu);
      }
      if (apv.length) {
        header.apv = b64uEncode(apv);
      }

      if (alg.wrap === null) {
        if (sharedCek) {
          throw sharedCekUnsupported(alg.alg);
        }
        const cek = concatKdf(z, enc.cekBytes * 8, enc.enc, apu, apv);
        return { cek, encryptedKey: EMPTY, header };
      }
      const wrapBits = alg.wrap === 'A128KW' ? 128 : 256;
      const kek = concatKdf(z, wrapBits, alg.alg, apu, apv);
      const cek = sharedCek ?? randomBytes(enc.cekBytes);
      return { cek, encryptedKey: aesKeyWrap(kek, cek), header };
    }
    /* c8 ignore next 2 */
    default:
      throw new JweError(ErrorCode.UNSUPPORTED_ALGORITHM, `unhandled key-management kind for ${alg.alg}.`);
  }
}

/**
 * Recover the CEK for one recipient.
 *
 * @param {AlgDescriptor} alg
 * @param {EncDescriptor} enc
 * @param {KeyInput} key
 * @param {Record<string, unknown>} header  The merged (protected + per-recipient) header.
 * @param {Buffer} encryptedKey
 * @returns {Buffer}
 */
export function unwrapCek(alg, enc, key, header, encryptedKey) {
  assertJwkUsage(key, alg, 'decrypt');
  // RFC 7516 §5.2 step 10: `dir` and bare ECDH-ES have an empty Encrypted Key.
  if ((alg.kind === 'dir' || (alg.kind === 'ecdh' && alg.wrap === null)) && encryptedKey.length) {
    throw decryptionFailed(`${alg.alg}: the Encrypted Key segment must be empty.`);
  }
  switch (alg.kind) {
    case 'dir': {
      return normalizeSymmetric(key, enc.cekBytes, alg.alg);
    }
    case 'aeskw': {
      const kek = normalizeSymmetric(key, /** @type {number} */ (alg.bits) / 8, alg.alg);
      return assertCekLength(aesKeyUnwrap(kek, encryptedKey), enc);
    }
    case 'rsa': {
      const privateKey = normalizePrivateKey(key);
      assertRsaPublicKey(privateKey);
      let cek;
      try {
        cek = privateDecrypt(
          { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: alg.hash },
          encryptedKey,
        );
      } catch (err) {
        throw decryptionFailed('RSA-OAEP unwrap failed — wrong key or corrupted encrypted key.', err);
      }
      return assertCekLength(cek, enc);
    }
    case 'ecdh': {
      const privateKey = normalizePrivateKey(key);
      const z = ecdhAgreeRecipient(privateKey, header.epk);
      const apu = header.apu === undefined ? Buffer.alloc(0) : b64uDecode(/** @type {string} */ (header.apu));
      const apv = header.apv === undefined ? Buffer.alloc(0) : b64uDecode(/** @type {string} */ (header.apv));

      if (alg.wrap === null) {
        return concatKdf(z, enc.cekBytes * 8, enc.enc, apu, apv);
      }
      const wrapBits = alg.wrap === 'A128KW' ? 128 : 256;
      const kek = concatKdf(z, wrapBits, alg.alg, apu, apv);
      return assertCekLength(aesKeyUnwrap(kek, encryptedKey), enc);
    }
    /* c8 ignore next 2 */
    default:
      throw new JweError(ErrorCode.UNSUPPORTED_ALGORITHM, `unhandled key-management kind for ${alg.alg}.`);
  }
}

const EMPTY = Buffer.alloc(0);

/**
 * @param {string} alg
 * @returns {JweError}
 */
function sharedCekUnsupported(alg) {
  return new JweError(
    ErrorCode.INVALID_ARGUMENT,
    `${alg} determines the content-encryption key itself and cannot share a CEK with other recipients — use it as the sole recipient.`,
  );
}

/**
 * @param {Buffer} cek
 * @param {EncDescriptor} enc
 * @returns {Buffer}
 */
function assertCekLength(cek, enc) {
  if (cek.length !== enc.cekBytes) {
    throw decryptionFailed(`recovered CEK is ${cek.length} bytes, expected ${enc.cekBytes} for ${enc.enc}.`);
  }
  return cek;
}

/**
 * Sender side of ECDH-ES: generate an ephemeral key on the recipient's
 * curve and compute the shared secret Z. Returns Z and the ephemeral
 * public key as a JWK for the `epk` header.
 *
 * @param {import('node:crypto').KeyObject} recipient
 * @returns {{ z: Buffer, epk: Record<string, unknown> }}
 */
function ecdhAgreeSender(recipient) {
  const curve = ecdhCurve(recipient);
  const ephemeral =
    curve.type === 'ec'
      ? generateKeyPairSync('ec', curve.options)
      : curve.type === 'x25519'
        ? generateKeyPairSync('x25519')
        : generateKeyPairSync('x448');
  const z = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient });
  return { z, epk: /** @type {Record<string, unknown>} */ (ephemeral.publicKey.export({ format: 'jwk' })) };
}

/**
 * Recipient side of ECDH-ES: rebuild the ephemeral public key from `epk`
 * and compute the shared secret Z with the recipient's private key.
 *
 * @param {import('node:crypto').KeyObject} privateKey
 * @param {unknown} epk
 * @returns {Buffer}
 */
function ecdhAgreeRecipient(privateKey, epk) {
  ecdhCurve(privateKey);
  if (!isObject(epk)) {
    throw new JweError(
      ErrorCode.INVALID_HEADER,
      'ECDH-ES: protected header is missing a valid "epk" (ephemeral public key).',
    );
  }
  let ephemeralPublic;
  try {
    ephemeralPublic = createPublicKey({
      key: /** @type {import('node:crypto').JsonWebKey} */ (epk),
      format: 'jwk',
    });
  } catch (err) {
    throw new JweError(
      ErrorCode.INVALID_HEADER,
      `ECDH-ES: "epk" is not a valid public key — ${err instanceof Error ? err.message : String(err)}`,
      {
        cause: err,
      },
    );
  }
  try {
    return diffieHellman({ privateKey, publicKey: ephemeralPublic });
  } catch (err) {
    throw decryptionFailed('ECDH-ES key agreement failed — the "epk" curve does not match the recipient key.', err);
  }
}
