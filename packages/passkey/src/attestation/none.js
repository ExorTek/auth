/**
 * "none" attestation (WebAuthn L3 §8.7). No attestation statement,
 * no trust chain. The attStmt object MUST be an empty CBOR map
 * (`a0`); anything else violates the spec and is rejected.
 */

import { attestationInvalid } from '../internal/guards.js';
import { assertAttStmtMap } from './_common.js';

/**
 * @param {object} params
 * @param {Map<unknown, unknown>} params.attStmt
 * @returns {{ format: 'none', trustPath: 'no-anchor' }}
 */
export function verifyNone({ attStmt }) {
  assertAttStmtMap(attStmt, 'none attestation');
  if (attStmt.size !== 0) {
    throw attestationInvalid(`none attestation: attStmt must be empty, got ${attStmt.size} field(s)`);
  }
  return { format: 'none', trustPath: 'no-anchor' };
}
