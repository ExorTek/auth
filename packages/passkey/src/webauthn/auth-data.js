/**
 * Parse `authenticatorData` — the fixed-prefix binary blob every
 * WebAuthn credential response includes. Layout (WebAuthn L3 §6.1):
 *
 *   rpIdHash                    32 bytes  SHA-256(RP ID)
 *   flags                        1 byte   see ./flags.js
 *   signCount                    4 bytes  big-endian uint32
 *   [attestedCredentialData]              iff AT flag set (§6.5.2)
 *     aaguid                    16 bytes
 *     credentialIdLength         2 bytes  big-endian uint16 (≤ 1023)
 *     credentialId              <length> bytes
 *     credentialPublicKey                 CBOR-encoded COSE Key
 *   [extensions]                          iff ED flag set — a CBOR map
 *
 * Registration responses include attestedCredentialData; assertion
 * responses do not. Extensions are optional in both.
 */

import { decodeWithLength } from '../cbor/decode.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { ByteReader } from '../internal/byte-reader.js';
import { decodeFlags } from './flags.js';

const MIN_AUTH_DATA = 37; // rpIdHash 32 + flags 1 + counter 4
const AAGUID_LEN = 16;
const MAX_CRED_ID_LEN = 1023; // CTAP2 §11.2.2 limit — anything larger is malformed

/**
 * Format a 16-byte AAGUID as the canonical `xxxxxxxx-xxxx-xxxx-
 * xxxx-xxxxxxxxxxxx` string used by MDS and browsers.
 *
 * @param {Uint8Array} aaguid
 * @returns {string}
 */
export function formatAaguid(aaguid) {
  if (!(aaguid instanceof Uint8Array) || aaguid.byteLength !== AAGUID_LEN) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      `authData: AAGUID must be a 16-byte Uint8Array (got ${aaguid?.byteLength})`,
    );
  }
  const hex = Array.from(aaguid, b => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * @typedef {import('./flags.js').AuthFlags} AuthFlags
 *
 * @typedef {object} AttestedCredentialData
 * @property {Uint8Array} aaguid           16 bytes.
 * @property {string} aaguidString         Canonical hyphenated form.
 * @property {Uint8Array} credentialId
 * @property {Map<number, unknown>} credentialPublicKey
 *   Raw COSE Key Map — feed to `importCoseKey` for a `KeyObject`.
 * @property {Uint8Array} credentialPublicKeyBytes
 *   The exact CBOR bytes that encoded the public key. Kept because
 *   some attestation checks re-hash this blob and byte-equality
 *   with the original is required.
 *
 * @typedef {object} ParsedAuthData
 * @property {Uint8Array} rpIdHash
 * @property {AuthFlags} flags
 * @property {number} signCount
 * @property {AttestedCredentialData | null} attestedCredentialData
 * @property {Map<unknown, unknown> | null} extensions  Raw decoded map, or null.
 * @property {Uint8Array} raw                            The input bytes, unchanged.
 */

/**
 * The attested credential data block (§6.5.2), present iff the AT flag is set.
 *
 * @param {ByteReader} reader  positioned after the signature counter
 * @param {Uint8Array} bytes  the whole authData
 * @returns {AttestedCredentialData}
 */
function readAttestedCredentialData(reader, bytes) {
  if (reader.remaining() < AAGUID_LEN + 2) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      'authData: AT flag set but attested credential data is truncated',
    );
  }
  const aaguid = reader.view(AAGUID_LEN);

  const credIdLen = reader.u16();
  if (credIdLen === 0) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, 'authData: attested credential data credentialIdLength is 0');
  }
  if (credIdLen > MAX_CRED_ID_LEN) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      `authData: credentialIdLength ${credIdLen} exceeds CTAP2 §11.2.2 max of ${MAX_CRED_ID_LEN}`,
    );
  }
  if (reader.remaining() < credIdLen) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      `authData: credentialId declares ${credIdLen} bytes but only ${reader.remaining()} left`,
    );
  }

  const credentialId = reader.view(credIdLen);

  // credentialPublicKey is a CBOR item; extensions may follow, so
  // decodeWithLength reports how many bytes the key consumed.
  const { value: pubKeyValue, bytesRead: keyBytes } = decodeWithLength(bytes.subarray(reader.offset));
  if (!(pubKeyValue instanceof Map)) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, 'authData: credentialPublicKey is not a CBOR map');
  }
  const credentialPublicKey = pubKeyValue;
  const credentialPublicKeyBytes = reader.view(keyBytes);

  return {
    aaguid,
    aaguidString: formatAaguid(aaguid),
    credentialId,
    credentialPublicKey,
    credentialPublicKeyBytes,
  };
}

/**
 * The trailing extensions map, present iff the ED flag is set.
 *
 * @param {ByteReader} reader
 * @param {Uint8Array} bytes  the whole authData
 * @returns {Map<unknown, unknown>}
 */
function readExtensions(reader, bytes) {
  if (reader.remaining() === 0) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, 'authData: ED flag set but extensions block missing');
  }
  const { value: extValue, bytesRead: extBytes } = decodeWithLength(bytes.subarray(reader.offset));
  if (!(extValue instanceof Map)) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, 'authData: extensions is not a CBOR map');
  }
  reader.skip(extBytes);
  return extValue;
}

/**
 * Parse an authenticator-data blob. Throws with an explicit reason
 * on any length / structure violation.
 *
 * @param {Uint8Array} bytes
 * @returns {ParsedAuthData}
 */
export function parseAuthData(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, 'authData: expected Uint8Array');
  }
  if (bytes.byteLength < MIN_AUTH_DATA) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      `authData: too short — need at least ${MIN_AUTH_DATA} bytes, got ${bytes.byteLength}`,
    );
  }

  // Every read below is length-checked first, with a message naming the field.
  const reader = new ByteReader(
    bytes,
    (n, offset) =>
      new PasskeyError(ErrorCode.AUTH_DATA_INVALID, `authData: truncated (need ${n} bytes at offset ${offset})`),
  );
  const rpIdHash = reader.view(32);
  const flags = decodeFlags(reader.u8());
  const signCount = reader.u32();

  const attestedCredentialData = flags.at ? readAttestedCredentialData(reader, bytes) : null;
  const extensions = flags.ed ? readExtensions(reader, bytes) : null;

  if (reader.remaining() !== 0) {
    throw new PasskeyError(ErrorCode.AUTH_DATA_INVALID, `authData: ${reader.remaining()} trailing byte(s) after parse`);
  }

  return {
    rpIdHash,
    flags,
    signCount,
    attestedCredentialData,
    extensions,
    raw: bytes,
  };
}
