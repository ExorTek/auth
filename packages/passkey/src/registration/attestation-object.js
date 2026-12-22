/**
 * The `attestationObject` side of `registration.finish`: decode it, and gate
 * `fmt` and `attStmt.x5c` before any verifier parses them.
 */

import { decode } from '../cbor/decode.js';
import { normaliseFmtKey, KNOWN_FORMATS } from '../attestation/index.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { attestationInvalid } from '../internal/guards.js';
import { isString, isArray } from '@exortek/shared/predicates';

/**
 * @param {Uint8Array} bytes  CBOR `{ fmt, authData, attStmt }`
 * @returns {{ fmt: string, authDataBytes: Uint8Array, attStmt: Map<unknown, unknown> }}
 */
export function decodeAttestationObject(bytes) {
  let attestationObject;
  try {
    attestationObject = decode(bytes);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      `registration.finish: attestationObject CBOR: ${/** @type {Error} */ (err).message}`,
    );
  }
  if (!(attestationObject instanceof Map)) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, 'registration.finish: attestationObject must be a CBOR map');
  }
  const fmt = attestationObject.get('fmt');
  const authDataBytes = attestationObject.get('authData');
  const attStmt = attestationObject.get('attStmt');
  if (!isString(fmt) || fmt.length === 0) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: attestationObject.fmt missing or not a string',
    );
  }
  if (!(authDataBytes instanceof Uint8Array)) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: attestationObject.authData missing or not bytes',
    );
  }
  if (!(attStmt instanceof Map)) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'registration.finish: attestationObject.attStmt missing or not a CBOR map',
    );
  }
  return { fmt: /** @type {string} */ (fmt), authDataBytes, attStmt };
}

/**
 * @param {string[] | undefined} explicit
 * @param {Record<string, unknown>} trustAnchors
 * @param {Record<string, unknown>} attestationOptions
 * @returns {Set<string>}
 */
function resolveAllowedFormats(explicit, trustAnchors, attestationOptions) {
  if (isArray(explicit)) {
    return new Set(explicit);
  }
  const allowed = new Set(['none']);
  for (const key of [...Object.keys(trustAnchors ?? {}), ...Object.keys(attestationOptions ?? {})]) {
    allowed.add(key);
    // Config keys may drop the dash (`fidou2f`); the wire fmt keeps it.
    for (const fmt of KNOWN_FORMATS) {
      if (normaliseFmtKey(fmt) === key) {
        allowed.add(fmt);
      }
    }
  }
  return allowed;
}

/**
 * @param {unknown} x5c
 * @param {number} maxCount
 * @param {number} maxCertBytes
 */
function assertX5cBounds(x5c, maxCount, maxCertBytes) {
  if (!isArray(x5c)) {
    return;
  }
  if (x5c.length > maxCount) {
    throw attestationInvalid(
      `registration.finish: attStmt.x5c has ${x5c.length} certificates, over the limit of ${maxCount}`,
    );
  }
  for (const cert of x5c) {
    if (cert instanceof Uint8Array && cert.byteLength > maxCertBytes) {
      throw attestationInvalid(
        `registration.finish: an x5c certificate is ${cert.byteLength} bytes, over the limit of ${maxCertBytes}`,
      );
    }
  }
}

/**
 * The client chose `fmt`; only run verifiers the RP opted into, and bound the
 * certificate input before any verifier parses it.
 *
 * @param {object} params
 * @param {string} params.fmt
 * @param {Map<unknown, unknown>} params.attStmt
 * @param {string[] | undefined} params.allowedAttestationFormats
 * @param {Record<string, unknown>} params.trustAnchors
 * @param {Record<string, unknown>} params.attestationOptions
 * @param {number} params.maxX5c
 * @param {number} params.maxX5cCertBytes
 */
export function assertAttestationAllowed(params) {
  const { fmt, attStmt, allowedAttestationFormats, trustAnchors, attestationOptions, maxX5c, maxX5cCertBytes } = params;
  const allowedFormats = resolveAllowedFormats(allowedAttestationFormats, trustAnchors, attestationOptions);
  if (!allowedFormats.has(fmt)) {
    throw new PasskeyError(
      ErrorCode.UNSUPPORTED_ATTESTATION_FORMAT,
      `registration.finish: attestation format "${fmt}" is not allowed (allowed: ${[...allowedFormats].join(', ')}); ` +
        'pass allowedAttestationFormats to accept it',
    );
  }
  assertX5cBounds(attStmt.get('x5c'), maxX5c, maxX5cCertBytes);
}
