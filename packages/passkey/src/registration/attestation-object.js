/**
 * The `attestationObject` side of `registration.finish`: decode it, and gate
 * `fmt` and `attStmt.x5c` before any verifier parses them.
 */

import { decode } from '../cbor/decode.js';
import { canonicalFormat, KNOWN_FORMATS } from '../attestation/index.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { attestationInvalid, invalidArgument } from '../internal/guards.js';
import { isString, isArray, isObject } from '@exortek/shared/predicates';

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
 * @param {unknown} metadata
 * @returns {Set<string>}
 */
function resolveAllowedFormats(explicit, trustAnchors, attestationOptions, metadata) {
  if (isArray(explicit)) {
    return new Set(explicit.map(entry => (isString(entry) ? (canonicalFormat(entry) ?? entry) : entry)));
  }
  // FIDO metadata carries the attestation roots of each model, so a caller
  // that passes it means to verify attested registrations: every
  // chain-bearing format is allowed.
  if (metadata !== undefined) {
    return new Set(KNOWN_FORMATS);
  }
  // `trustAnchors` and `attestationOptions` are keyed by wire fmt already
  // (see normaliseFormatConfig).
  return new Set(['none', ...Object.keys(trustAnchors ?? {}), ...Object.keys(attestationOptions ?? {})]);
}

/**
 * Re-key a per-format config object (`trustAnchors`, `attestationOptions`)
 * by wire fmt. A key may use any case and drop the dashes (`fidoU2f`,
 * `fidou2f`, `fido-u2f`). A key that names no known format would otherwise
 * be ignored without a word, leaving the format unverified, so it is refused.
 *
 * @param {unknown} config
 * @param {'trustAnchors' | 'attestationOptions'} name
 * @returns {Record<string, any>}
 */
export function normaliseFormatConfig(config, name) {
  if (!isObject(config)) {
    throw invalidArgument(`registration.finish: ${name} must be an object keyed by attestation format`);
  }
  /** @type {Record<string, any>} */
  const byFormat = {};
  for (const [key, value] of Object.entries(config)) {
    const fmt = canonicalFormat(key);
    if (fmt === undefined) {
      throw invalidArgument(
        `registration.finish: ${name} key "${key}" names no attestation format (known: ${KNOWN_FORMATS.join(', ')})`,
      );
    }
    if (Object.hasOwn(byFormat, fmt)) {
      throw invalidArgument(`registration.finish: ${name} names the "${fmt}" format twice`);
    }
    if (name === 'trustAnchors' && !isArray(value)) {
      throw invalidArgument(`registration.finish: trustAnchors["${key}"] must be an array of certificates`);
    }
    byFormat[fmt] = value;
  }
  return byFormat;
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
 * @param {Record<string, object>} [params.metadata]  `buildAaguidIndex()` result
 * @param {number} params.maxX5c
 * @param {number} params.maxX5cCertBytes
 */
export function assertAttestationAllowed(params) {
  const {
    fmt,
    attStmt,
    allowedAttestationFormats,
    trustAnchors,
    attestationOptions,
    metadata,
    maxX5c,
    maxX5cCertBytes,
  } = params;
  const allowedFormats = resolveAllowedFormats(allowedAttestationFormats, trustAnchors, attestationOptions, metadata);
  // Packed self attestation carries no certificate: one signature check with
  // the credential key, and it reports `trustPath: 'self'`. A client may pass
  // it through unchanged even when the RP asked for `attestation: 'none'`
  // (WebAuthn L3 §5.1.3), so the default gate lets it in. With an explicit
  // list the caller decides.
  const selfAttestation = !isArray(allowedAttestationFormats) && fmt === 'packed' && attStmt.get('x5c') === undefined;
  if (!allowedFormats.has(fmt) && !selfAttestation) {
    throw new PasskeyError(
      ErrorCode.UNSUPPORTED_ATTESTATION_FORMAT,
      `registration.finish: attestation format "${fmt}" is not allowed (allowed: ${[...allowedFormats].join(', ')}` +
        `${allowedFormats.has('packed') || isArray(allowedAttestationFormats) ? '' : ', packed without x5c'}); ` +
        'pass allowedAttestationFormats to accept it',
    );
  }
  assertX5cBounds(attStmt.get('x5c'), maxX5c, maxX5cCertBytes);
}
