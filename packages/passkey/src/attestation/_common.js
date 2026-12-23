/**
 * The steps the attestation verifiers share. `label` prefixes every error
 * message and names the format (`'packed attestation'`, `'tpm'`, …).
 */

import { findExtension, readTlv, TAG } from '../asn1/der.js';
import { COSE_EC2, COSE_KTY, COSE_LABEL, EC_CURVE, assertKeyMatchesAlgorithm } from '../cose/key.js';
import { PasskeyError } from '../errors.js';
import { chainFailure, verifyChain } from '../x509/chain.js';
import { bytesEqual } from '../internal/bytes.js';
import { isArray } from '@exortek/shared/predicates';
import { attestationInvalid } from '../internal/guards.js';

const AAGUID_OID = '1.3.6.1.4.1.45724.1.1.4';

/**
 * What `registration.finish` hands every attestation verifier.
 *
 * @typedef {object} AttestationInput
 * @property {Map<unknown, unknown>} attStmt
 * @property {Uint8Array} authDataBytes  raw authData for signature-input reassembly
 * @property {Uint8Array} clientDataHash SHA-256(clientDataJSON)
 * @property {import('../webauthn/auth-data.js').AttestedCredentialData} attestedCredentialData
 * @property {Array<unknown>} [trustAnchors]
 * @property {string[]} [allowCriticalExtensions]
 * @property {boolean} [allowWeakCertAlgorithms]
 */

/**
 * @param {unknown} attStmt
 * @param {string} label
 */
export function assertAttStmtMap(attStmt, label) {
  if (!(attStmt instanceof Map)) {
    throw attestationInvalid(`${label}: attStmt is not a CBOR map`);
  }
}

/**
 * @param {Map<unknown, unknown>} attStmt
 * @param {string} label
 * @returns {Uint8Array}
 */
export function readSig(attStmt, label) {
  const sig = attStmt.get('sig');
  if (!(sig instanceof Uint8Array) || sig.byteLength === 0) {
    throw attestationInvalid(`${label}: attStmt.sig missing or empty`);
  }
  return sig;
}

/**
 * @param {Map<unknown, unknown>} attStmt
 * @param {string} label
 * @returns {{ alg: number, sig: Uint8Array }}
 */
export function readAlgAndSig(attStmt, label) {
  const alg = attStmt.get('alg');
  if (typeof alg !== 'number') {
    throw attestationInvalid(`${label}: attStmt.alg missing or not an integer`);
  }
  return { alg, sig: readSig(attStmt, label) };
}

/**
 * WebAuthn L3 §8.2 step 2: the attestation certificate's key must fit
 * `attStmt.alg`. Node verifies with whatever the key is, so an ECDSA leaf
 * declared as RS256 would otherwise verify.
 *
 * @param {import('node:crypto').KeyObject} publicKey  leaf certificate key
 * @param {number} alg  `attStmt.alg`
 * @param {string} label
 */
export function assertLeafKeyFitsAlg(publicKey, alg, label) {
  try {
    assertKeyMatchesAlgorithm(publicKey, alg);
  } catch (err) {
    if (!(err instanceof PasskeyError)) {
      throw err;
    }
    throw attestationInvalid(`${label}: attestation certificate key does not fit attStmt.alg (${err.message})`, {
      cause: err,
    });
  }
}

/**
 * `attStmt.x5c` as a non-empty array of byte strings, not yet parsed.
 *
 * @param {Map<unknown, unknown>} attStmt
 * @param {string} label
 * @returns {Uint8Array[]}
 */
export function readX5c(attStmt, label) {
  const x5c = attStmt.get('x5c');
  if (!isArray(x5c) || x5c.length === 0) {
    throw attestationInvalid(`${label}: attStmt.x5c must be a non-empty array`);
  }
  if (!x5c.every(cert => cert instanceof Uint8Array)) {
    throw attestationInvalid(`${label}: attStmt.x5c entries must be byte strings`);
  }
  return /** @type {Uint8Array[]} */ (x5c);
}

/**
 * Verify the chain against the RP's anchors, when it supplied any.
 *
 * @param {object} params
 * @param {import('node:crypto').X509Certificate[]} params.chain
 * @param {Array<unknown>} [params.trustAnchors]
 * @param {string[]} [params.allowCriticalExtensions]
 * @param {boolean} [params.allowWeakCertAlgorithms]
 * @param {string} label
 * @returns {'trust-anchor' | 'no-anchor'}
 */
export function resolveTrustPath({ chain, trustAnchors, allowCriticalExtensions, allowWeakCertAlgorithms }, label) {
  if (!trustAnchors || trustAnchors.length === 0) {
    return 'no-anchor';
  }
  try {
    verifyChain({
      x5c: chain,
      // The caller's array as given: verifyChain caches its parse per array.
      trustAnchors: /** @type {any} */ (trustAnchors),
      allowCriticalExtensions,
      allowWeakCertAlgorithms,
    });
  } catch (err) {
    throw chainFailure(label, err);
  }
  return 'trust-anchor';
}

/**
 * The AAGUID of the FIDO certificate extension, if the certificate has one:
 * extnValue is an OCTET STRING wrapping the 16-byte AAGUID.
 *
 * @param {Uint8Array} certDer
 * @returns {Uint8Array | null}
 */
export function readCertAaguid(certDer) {
  const outer = findExtension(certDer, AAGUID_OID);
  if (outer === null) {
    return null;
  }
  const inner = readTlv(outer);
  if (inner.tag !== TAG.OCTET_STRING || inner.contents.byteLength !== 16) {
    throw attestationInvalid('attestation: AAGUID extension is not a 16-byte OCTET STRING');
  }
  return inner.contents;
}

/**
 * WebAuthn L3 §8.2, §8.3: an attestation certificate carrying the FIDO AAGUID
 * extension must name the same authenticator model as authData.
 *
 * @param {Uint8Array} certDer
 * @param {Uint8Array} aaguid  from authData
 * @param {string} label
 * @returns {true | undefined}  `undefined` without the extension
 */
export function assertCertAaguidMatches(certDer, aaguid, label) {
  const certAaguid = readCertAaguid(certDer);
  if (certAaguid === null) {
    return undefined;
  }
  if (!bytesEqual(certAaguid, aaguid)) {
    throw attestationInvalid(`${label}: cert AAGUID extension does not match authData AAGUID`);
  }
  return true;
}

/**
 * ANSI X9.62 uncompressed point of 32-byte coordinates: `0x04 || x || y`.
 *
 * @param {Uint8Array} x
 * @param {Uint8Array} y
 * @returns {Uint8Array}
 */
export function uncompressedPoint(x, y) {
  const out = new Uint8Array(65);
  out[0] = 0x04;
  out.set(x, 1);
  out.set(y, 33);
  return out;
}

/**
 * The credential public key as an uncompressed point; it must be EC2 on P-256.
 *
 * @param {Map<any, any>} coseKey
 * @param {string} label
 * @returns {Uint8Array}
 */
export function ec2P256Point(coseKey, label) {
  if (
    coseKey.get(COSE_LABEL.KTY) !== COSE_KTY.EC2 ||
    EC_CURVE[/** @type {keyof typeof EC_CURVE} */ (coseKey.get(COSE_EC2.CRV))] !== 'P-256'
  ) {
    throw attestationInvalid(`${label}: credential key must be EC2 / P-256`);
  }
  const x = coseKey.get(COSE_EC2.X);
  const y = coseKey.get(COSE_EC2.Y);
  if (!(x instanceof Uint8Array) || x.byteLength !== 32 || !(y instanceof Uint8Array) || y.byteLength !== 32) {
    throw attestationInvalid(`${label}: credential key x / y must be 32-byte coordinates`);
  }
  return uncompressedPoint(x, y);
}

/**
 * @param {import('node:crypto').X509Certificate} leaf
 * @param {string} label
 */
export function assertLeafIsP256(leaf, label) {
  const { asymmetricKeyType, asymmetricKeyDetails } = leaf.publicKey;
  if (asymmetricKeyType !== 'ec' || asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw attestationInvalid(
      `${label}: certificate must carry an EC P-256 public key (got ${asymmetricKeyType} / ${asymmetricKeyDetails?.namedCurve ?? 'unknown curve'})`,
    );
  }
}
