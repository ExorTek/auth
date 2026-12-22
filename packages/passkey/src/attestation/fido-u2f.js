/**
 * "fido-u2f" attestation (WebAuthn L3 §8.6).
 *
 * The legacy U2F wire format re-cast as a WebAuthn attestation
 * statement. Older security keys and some transitional Android
 * authenticators still ship this. Fixed constraints:
 *
 *   - `alg` is implicit ES256 (ECDSA-SHA256). There is no `alg`
 *     field in the attStmt — the credential public key MUST be
 *     ES256 / P-256, and the attestation signature is verified
 *     with the same digest.
 *   - The credential public key inside authData MUST decode to a
 *     COSE EC2 key with `alg = -7`, `crv = P-256`.
 *   - Signed input is the U2F Raw Message layout: the RESERVED
 *     byte 0x00, then rpIdHash, then clientDataHash, then
 *     credentialId, then the credential public key in the classic
 *     ANSI X9.62 uncompressed form (0x04 || x || y, 65 bytes).
 *   - The certificate chain in `x5c` is exactly one certificate
 *     (leaf) per §8.6 step 1. Anything else violates the spec.
 *
 * Reference: WebAuthn L3 §8.6 (FIDO U2F Attestation Statement
 * Format); FIDO U2F Raw Messages §4.3.
 */

import { parseCert } from '../x509/chain.js';
import { algorithmForId, verifyCoseSignature, COSE_EC2, COSE_KTY, COSE_LABEL, EC_CURVE } from '../cose/key.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { isArray } from '@exortek/shared/predicates';
import { attestationInvalid } from '../internal/guards.js';
import { assertAttStmtMap, readSig, ec2P256Point, assertLeafIsP256, resolveTrustPath } from './_common.js';

const ES256 = -7;

/**
 * @param {object} params
 * @param {Map<unknown, unknown>} params.attStmt
 * @param {Uint8Array} params.authDataBytes
 * @param {Uint8Array} params.clientDataHash
 * @param {import('../webauthn/auth-data.js').AttestedCredentialData} params.attestedCredentialData
 * @param {Array<unknown>} [params.trustAnchors]
 * @returns {{ format: 'fido-u2f', trustPath: 'trust-anchor' | 'no-anchor', certChain: import('node:crypto').X509Certificate[] }}
 */
export function verifyFidoU2f({
  attStmt,
  authDataBytes,
  clientDataHash,
  attestedCredentialData,
  trustAnchors,
  allowCriticalExtensions,
  allowWeakCertAlgorithms,
}) {
  assertAttStmtMap(attStmt, 'fido-u2f attestation');
  const x5cRaw = attStmt.get('x5c');

  if (!isArray(x5cRaw) || x5cRaw.length !== 1 || !(x5cRaw[0] instanceof Uint8Array)) {
    throw attestationInvalid('fido-u2f attestation: x5c must be a single-element array of bytes (§8.6 step 1)');
  }
  const sig = readSig(attStmt, 'fido-u2f attestation');

  // Credential key must be ES256 / P-256 — the format has no alg
  // field and the RP MUST verify with SHA-256 (§8.6 step 2).
  const coseKey = attestedCredentialData.credentialPublicKey;
  const kty = coseKey.get(COSE_LABEL.KTY);
  const alg = coseKey.get(COSE_LABEL.ALG);
  const crv = coseKey.get(COSE_EC2.CRV);
  if (kty !== COSE_KTY.EC2 || alg !== ES256 || EC_CURVE[crv] !== 'P-256') {
    throw attestationInvalid(
      `fido-u2f attestation: credential public key must be EC2 / ES256 / P-256 (got kty=${kty}, alg=${alg}, crv=${crv})`,
    );
  }
  const publicKeyU2F = ec2P256Point(coseKey, 'fido-u2f attestation');

  // Build the U2F Raw Message: 0x00 || rpIdHash || clientDataHash ||
  // credentialId || publicKeyU2F. rpIdHash is the first 32 bytes of
  // authData. publicKeyU2F is the ANSI X9.62 uncompressed point.
  const rpIdHash = authDataBytes.subarray(0, 32);
  const credentialId = attestedCredentialData.credentialId;
  const signed = new Uint8Array(1 + 32 + 32 + credentialId.byteLength + publicKeyU2F.byteLength);
  let pos = 0;
  signed[pos++] = 0x00;
  signed.set(rpIdHash, pos);
  pos += 32;
  signed.set(clientDataHash, pos);
  pos += 32;
  signed.set(credentialId, pos);
  pos += credentialId.byteLength;
  signed.set(publicKeyU2F, pos);

  const leaf = parseCert(x5cRaw[0], 'fido-u2f');

  // The leaf must carry an EC public key on P-256 — no other key
  // type is legal for U2F (FIDO U2F Authenticator Specification §5.6).
  assertLeafIsP256(leaf, 'fido-u2f attestation');

  if (!verifyCoseSignature(leaf.publicKey, algorithmForId(ES256), signed, sig)) {
    throw new PasskeyError(
      ErrorCode.SIGNATURE_INVALID,
      'fido-u2f attestation: signature does not verify against leaf certificate',
    );
  }

  const trustPath = resolveTrustPath(
    { chain: [leaf], trustAnchors, allowCriticalExtensions, allowWeakCertAlgorithms },
    'fido-u2f attestation',
  );

  return { format: 'fido-u2f', trustPath, certChain: [leaf] };
}
