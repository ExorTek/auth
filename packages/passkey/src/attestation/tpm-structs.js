/**
 * Parsers for the two TCG structures a "tpm" attestation carries —
 * `TPMT_PUBLIC` and `TPMS_ATTEST` — and the TPM "name" of a public area
 * (TPM 2.0 Library Part 2). Verification lives in `tpm.js`.
 */

import { createHash } from 'node:crypto';
import { MIN_RSA_MODULUS_BYTES } from '../cose/key.js';
import { ByteReader } from '../internal/byte-reader.js';
import { attestationInvalid } from '../internal/guards.js';

const TPM_GENERATED_VALUE = 0xff544347;
const TPM_ST_ATTEST_CERTIFY = 0x8017;
const TPM_ALG_RSA = 0x0001;
const TPM_ALG_ECC = 0x0023;
const TPM_ALG_NULL = 0x0010;

const TPM_ECC_CURVE = /** @type {const} */ ({
  0x0003: 'P-256',
  0x0004: 'P-384',
  0x0005: 'P-521',
});

// TPM hash algs → node digest name (+ output length in bytes).
const TPM_HASH_ALG = /** @type {const} */ ({
  0x0004: { node: 'sha1', length: 20 },
  0x000b: { node: 'sha256', length: 32 },
  0x000c: { node: 'sha384', length: 48 },
  0x000d: { node: 'sha512', length: 64 },
});

/**
 * @typedef {{ kind: 'rsa', modulus: Uint8Array, exponent: number }
 *   | { kind: 'ec', curve: string, x: Uint8Array, y: Uint8Array }} TpmPublicKey
 */

/** @param {Uint8Array} bytes */
const tpmReader = bytes =>
  new ByteReader(bytes, (n, offset) => attestationInvalid(`tpm: TPM struct truncated (need ${n} at offset ${offset})`));

/**
 * Read a TPM2B: 2-byte length + `length` bytes.
 *
 * @param {ByteReader} r
 */
const readTpm2b = r => r.view(r.u16());

/**
 * Parse a TPMT_PUBLIC blob. Returns the algorithm identifier and the
 * key material in a shape ready to compare against a COSE key.
 *
 * @param {Uint8Array} bytes
 */
export function parsePubArea(bytes) {
  const r = tpmReader(bytes);
  const type = r.u16();
  const nameAlgTpm = r.u16();
  const nameAlg = TPM_HASH_ALG[/** @type {keyof typeof TPM_HASH_ALG} */ (nameAlgTpm)];
  if (!nameAlg) {
    throw attestationInvalid(`tpm: pubArea nameAlg 0x${nameAlgTpm.toString(16)} not supported`);
  }
  r.u32(); // objectAttributes — we don't use it beyond parsing
  readTpm2b(r); // authPolicy

  /** @type {TpmPublicKey} */
  let key;
  if (type === TPM_ALG_RSA) {
    // TPMS_RSA_PARMS
    if (r.u16() !== TPM_ALG_NULL) {
      throw attestationInvalid('tpm: pubArea RSA symmetric alg must be TPM_ALG_NULL');
    }
    if (r.u16() !== TPM_ALG_NULL) {
      throw attestationInvalid('tpm: pubArea RSA scheme must be TPM_ALG_NULL');
    }
    const keyBits = r.u16();
    let exponent = r.u32();
    if (exponent === 0) {
      exponent = 65537; // TPM 2.0 default when field is zero
    }
    const modulus = readTpm2b(r);
    if (modulus.byteLength * 8 !== keyBits) {
      throw attestationInvalid(
        `tpm: pubArea RSA keyBits (${keyBits}) does not match modulus length (${modulus.byteLength * 8})`,
      );
    }
    if (modulus.byteLength < MIN_RSA_MODULUS_BYTES) {
      throw attestationInvalid(
        `tpm: pubArea RSA modulus is ${modulus.byteLength * 8} bits, minimum ${MIN_RSA_MODULUS_BYTES * 8}`,
      );
    }
    key = { kind: 'rsa', modulus, exponent };
  } else if (type === TPM_ALG_ECC) {
    if (r.u16() !== TPM_ALG_NULL) {
      throw attestationInvalid('tpm: pubArea ECC symmetric alg must be TPM_ALG_NULL');
    }
    if (r.u16() !== TPM_ALG_NULL) {
      throw attestationInvalid('tpm: pubArea ECC scheme must be TPM_ALG_NULL');
    }
    const curveId = r.u16();
    const curveName = TPM_ECC_CURVE[/** @type {keyof typeof TPM_ECC_CURVE} */ (curveId)];
    if (!curveName) {
      throw attestationInvalid(`tpm: pubArea ECC curveID 0x${curveId.toString(16)} not supported`);
    }
    if (r.u16() !== TPM_ALG_NULL) {
      throw attestationInvalid('tpm: pubArea ECC KDF scheme must be TPM_ALG_NULL');
    }
    const x = readTpm2b(r);
    const y = readTpm2b(r);
    key = { kind: 'ec', curve: curveName, x, y };
  } else {
    throw attestationInvalid(`tpm: pubArea type 0x${type.toString(16)} not supported (want RSA 0x0001 or ECC 0x0023)`);
  }

  if (r.remaining() !== 0) {
    throw attestationInvalid(`tpm: pubArea has ${r.remaining()} trailing byte(s)`);
  }

  return { type, nameAlgTpm, nameAlg, key };
}

/**
 * Parse a TPMS_ATTEST (certInfo). We only support TPM_ST_ATTEST_CERTIFY.
 *
 * @param {Uint8Array} bytes
 */
export function parseCertInfo(bytes) {
  const r = tpmReader(bytes);
  const magic = r.u32();
  if (magic !== TPM_GENERATED_VALUE) {
    throw attestationInvalid(
      `tpm: certInfo magic must be TPM_GENERATED_VALUE (0xff544347), got 0x${magic.toString(16)}`,
    );
  }
  const type = r.u16();
  if (type !== TPM_ST_ATTEST_CERTIFY) {
    throw attestationInvalid(`tpm: certInfo type must be TPM_ST_ATTEST_CERTIFY (0x8017), got 0x${type.toString(16)}`);
  }
  const qualifiedSigner = readTpm2b(r);
  const extraData = readTpm2b(r);
  // TPMS_CLOCK_INFO: clock (u64) + resetCount (u32) + restartCount (u32) + safe (u8)
  r.skip(8 + 4 + 4 + 1);
  r.skip(8); // firmwareVersion (u64)
  // TPMS_CERTIFY_INFO: name + qualifiedName (both TPM2B_NAME)
  const name = readTpm2b(r);
  const qualifiedName = readTpm2b(r);
  if (r.remaining() !== 0) {
    throw attestationInvalid(`tpm: certInfo has ${r.remaining()} trailing byte(s)`);
  }
  return { magic, type, qualifiedSigner, extraData, name, qualifiedName };
}

/**
 * Compute the TPM "name" of a public area:
 *   name = nameAlg (2 bytes big-endian) || Hash_nameAlg(pubArea)
 *
 * @param {Uint8Array} pubAreaBytes
 * @param {{ node: string }} nameAlg
 * @param {number} nameAlgTpm
 */
export function computeName(pubAreaBytes, nameAlg, nameAlgTpm) {
  const digest = createHash(nameAlg.node).update(pubAreaBytes).digest();
  const out = new Uint8Array(2 + digest.byteLength);
  out[0] = (nameAlgTpm >> 8) & 0xff;
  out[1] = nameAlgTpm & 0xff;
  out.set(digest, 2);
  return out;
}
