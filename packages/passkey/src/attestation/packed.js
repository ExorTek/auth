/**
 * "packed" attestation (WebAuthn L3 §8.2). Two modes:
 *
 *   - "self" (no x5c): the attestation is signed with the newly
 *     minted credential's private key. Signature verifies with the
 *     credentialPublicKey from authData. `alg` MUST match the COSE
 *     algorithm advertised by the credential key.
 *
 *   - "full" (x5c present): the attestation is signed with the
 *     attestation certificate's private key. Signature verifies
 *     with x5c[0]'s public key. The certificate chain must
 *     terminate at an RP-trusted anchor. If the leaf cert carries
 *     the FIDO AAGUID extension (OID 1.3.6.1.4.1.45724.1.1.4), its
 *     value MUST match authData's aaguid.
 *
 * Signed data: `authData || clientDataHash`.
 */

import { importCoseKey, algorithmForId, verifyCoseSignature, COSE_LABEL } from '../cose/key.js';
import { parseCert } from '../x509/chain.js';
import { concat } from '../internal/bytes.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { listExtensions } from '../asn1/der.js';

const AAGUID_EXTENSION_OID = '1.3.6.1.4.1.45724.1.1.4';
import { hasSubjectAttribute, parseSubject } from '../x509/subject.js';
import { isBoolean } from '@exortek/shared/predicates';
import { invalidArgument, attestationInvalid } from '../internal/guards.js';
import {
  assertAttStmtMap,
  assertLeafKeyFitsAlg,
  readAlgAndSig,
  readX5c,
  assertCertAaguidMatches,
  resolveTrustPath,
} from './_common.js';

/**
 * Self attestation: the credential key signs for itself.
 *
 * @param {object} params
 * @param {number} params.alg
 * @param {Uint8Array} params.sig
 * @param {ReturnType<typeof algorithmForId>} params.algParams
 * @param {Uint8Array} params.signed  authData || clientDataHash
 * @param {import('../webauthn/auth-data.js').AttestedCredentialData} params.attestedCredentialData
 * @returns {{ format: 'packed', trustPath: 'self' }}
 */
function verifySelfAttestation({ alg, sig, algParams, signed, attestedCredentialData }) {
  // alg MUST match credentialPublicKey.alg (WebAuthn L3 §8.2 step 3.1).
  const credAlg = attestedCredentialData.credentialPublicKey.get(COSE_LABEL.ALG);
  if (credAlg !== alg) {
    throw attestationInvalid(
      `packed self-attestation: attStmt.alg (${alg}) does not match credentialPublicKey.alg (${credAlg})`,
    );
  }
  const { publicKey } = importCoseKey(attestedCredentialData.credentialPublicKey);
  if (!verifyCoseSignature(publicKey, algParams, signed, sig)) {
    throw new PasskeyError(
      ErrorCode.SIGNATURE_INVALID,
      'packed self-attestation: signature does not verify against credential public key',
    );
  }
  return { format: 'packed', trustPath: 'self' };
}

/**
 * The attestation certificate requirements of WebAuthn L3 §8.2 / §8.2.1.
 *
 * @param {object} params
 * @param {import('node:crypto').X509Certificate} params.leaf
 * @param {Uint8Array} params.leafDer
 * @param {Uint8Array} params.aaguid  from authData
 * @param {boolean} params.requireSubjectFields
 * @returns {true | undefined} whether the leaf carries a matching AAGUID extension
 */
function assertLeafProfile({ leaf, leafDer, aaguid, requireSubjectFields }) {
  // The AAGUID extension MUST NOT be marked critical (WebAuthn L3 §8.2.1).
  let extensions;
  try {
    extensions = listExtensions(leafDer);
  } catch (err) {
    throw attestationInvalid(`packed attestation: ${/** @type {Error} */ (err).message}`, { cause: err });
  }
  if (extensions.some(e => e.oid === AAGUID_EXTENSION_OID && e.critical)) {
    throw attestationInvalid('packed attestation: the AAGUID extension must not be marked critical (§8.2.1)');
  }

  const aaguidExtensionOk = assertCertAaguidMatches(leafDer, aaguid, 'packed attestation');

  // Basic packed leaf-cert sanity per WebAuthn L3 §8.2 step 2.3:
  //   version=3, subject-OU="Authenticator Attestation", subject-CN/O
  //   present, basicConstraints CA:FALSE.
  // Compare the parsed OU attribute exactly — a substring match was
  // satisfied by any value containing the text (`O=Evil OU=Authenticator
  // Attestation`).
  const subject = leaf.subject.replace(/\r/g, '');
  if (!hasSubjectAttribute(subject, 'OU', 'Authenticator Attestation')) {
    throw attestationInvalid(
      `packed attestation: leaf subject missing "OU=Authenticator Attestation" per §8.2 step 2.3 (got: ${subject.replace(/\n/g, ' ')})`,
    );
  }
  if (requireSubjectFields) {
    const present = new Set(
      parseSubject(subject)
        .filter(([, value]) => value.trim().length > 0)
        .map(([type]) => type),
    );
    for (const field of ['C', 'O', 'CN']) {
      if (!present.has(field)) {
        throw attestationInvalid(
          `packed attestation: leaf subject missing a non-empty ${field} per §8.2 step 2.3 (pass requireSubjectFields: false to accept it)`,
        );
      }
    }
  }
  if (leaf.ca === true) {
    throw attestationInvalid('packed attestation: leaf basicConstraints CA must be FALSE (§8.2 step 2.3)');
  }
  return aaguidExtensionOk;
}

/**
 * @param {import('./_common.js').AttestationInput & { requireSubjectFields?: boolean }} params
 * @returns {{
 *   format: 'packed',
 *   trustPath: 'self' | 'trust-anchor' | 'no-anchor',
 *   certChain?: import('node:crypto').X509Certificate[],
 *   aaguidExtensionOk?: boolean,
 * }}
 */
export function verifyPacked({
  attStmt,
  authDataBytes,
  clientDataHash,
  attestedCredentialData,
  trustAnchors,
  allowCriticalExtensions,
  allowWeakCertAlgorithms,
  requireSubjectFields = true,
}) {
  assertAttStmtMap(attStmt, 'packed attestation');
  const { alg, sig } = readAlgAndSig(attStmt, 'packed attestation');
  const x5cValue = attStmt.get('x5c');

  const algParams = algorithmForId(alg);
  const signed = concat(authDataBytes, clientDataHash);

  if (x5cValue === undefined) {
    return verifySelfAttestation({ alg, sig, algParams, signed, attestedCredentialData });
  }

  // Full attestation with x5c.
  const x5cRaw = readX5c(attStmt, 'packed attestation');
  const chain = x5cRaw.map(der => parseCert(der, 'packed'));
  const leaf = chain[0];

  // Signature verifies with the leaf certificate's public key, which must
  // fit the declared alg.
  assertLeafKeyFitsAlg(leaf.publicKey, alg, 'packed attestation');
  if (!verifyCoseSignature(leaf.publicKey, algParams, signed, sig)) {
    throw new PasskeyError(
      ErrorCode.SIGNATURE_INVALID,
      'packed attestation: signature does not verify against leaf certificate',
    );
  }

  if (!isBoolean(requireSubjectFields)) {
    throw invalidArgument('packed attestation: requireSubjectFields must be a boolean');
  }

  const aaguidExtensionOk = assertLeafProfile({
    leaf,
    leafDer: x5cRaw[0],
    aaguid: attestedCredentialData.aaguid,
    requireSubjectFields,
  });

  const trustPath = resolveTrustPath(
    { chain, trustAnchors, allowCriticalExtensions, allowWeakCertAlgorithms },
    'packed attestation',
  );

  return { format: 'packed', trustPath, certChain: chain, aaguidExtensionOk };
}
