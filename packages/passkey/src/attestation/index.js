/**
 * Attestation format dispatcher.
 *
 * WebAuthn `attestationObject` decodes to a CBOR map:
 *   { fmt: "<name>", authData: Uint8Array, attStmt: Map }
 *
 * Each format handler takes `{ attStmt, authDataBytes, clientDataHash,
 * attestedCredentialData, trustAnchors, ... }` and returns a small
 * report `{ format, trustPath, ... }`. Formats we don't recognise
 * throw `UNSUPPORTED_ATTESTATION_FORMAT` with a clear message.
 */

import { PasskeyError, ErrorCode } from '../errors.js';
import { verifyNone } from './none.js';
import { verifyPacked } from './packed.js';
import { verifyFidoU2f } from './fido-u2f.js';
import { verifyApple } from './apple.js';
import { verifyAndroidSafetynet } from './android-safetynet.js';
import { verifyAndroidKey } from './android-key.js';
import { verifyTpm } from './tpm.js';

const VERIFIERS = Object.freeze({
  none: verifyNone,
  packed: verifyPacked,
  'fido-u2f': verifyFidoU2f,
  apple: verifyApple,
  'android-safetynet': verifyAndroidSafetynet,
  'android-key': verifyAndroidKey,
  tpm: verifyTpm,
});

/** The `fmt` identifiers this package verifies. */
export const KNOWN_FORMATS = Object.freeze(Object.keys(VERIFIERS));

/**
 * Config keys may drop the dash (`fidou2f` for `fido-u2f`).
 *
 * @param {string} fmt
 */
export function normaliseFmtKey(fmt) {
  return fmt.replace(/-/g, '');
}

/**
 * The wire `fmt` a config key names, ignoring case and dashes: `fido-u2f`,
 * `fidou2f` and `fidoU2f` all name `fido-u2f`.
 *
 * @param {string} key
 * @returns {string | undefined}  undefined when the key names no known format
 */
export function canonicalFormat(key) {
  const folded = normaliseFmtKey(key.toLowerCase());
  return KNOWN_FORMATS.find(fmt => normaliseFmtKey(fmt) === folded);
}

/**
 * @param {string} fmt
 * @returns {(input: any) => { format: string, trustPath: string, certChain?: import('node:crypto').X509Certificate[], aaguidExtensionOk?: boolean }}
 */
export function getVerifier(fmt) {
  if (!Object.hasOwn(VERIFIERS, fmt)) {
    throw new PasskeyError(
      ErrorCode.UNSUPPORTED_ATTESTATION_FORMAT,
      `attestation format "${fmt}" is not supported yet`,
    );
  }
  return VERIFIERS[/** @type {keyof typeof VERIFIERS} */ (fmt)];
}
