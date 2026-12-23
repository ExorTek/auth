/**
 * "android-safetynet" attestation (WebAuthn L3 §8.5).
 *
 * Google's SafetyNet Attestation API — historically the way stock
 * Android reported hardware integrity to the RP. Google deprecated
 * SafetyNet in 2023 in favour of Play Integrity, but old
 * authenticators still ship this and the WebAuthn spec still
 * recognises the format.
 *
 * Wire shape:
 *   attStmt = { ver: string, response: Uint8Array }
 *   response is a compact JWS: `<header>.<payload>.<signature>`
 *     header.x5c   — attestation cert chain (leaf CN "attest.android.com")
 *     header.alg   — always "RS256"
 *     payload:
 *       nonce               base64(SHA-256(authData || clientDataHash))
 *       ctsProfileMatch     bool  — CTS/Play Protect integrity
 *       basicIntegrity      bool
 *       timestampMs         number
 *       apkPackageName / apkDigestSha256 / apkCertificateDigestSha256
 *
 * Verify:
 *   1. Split JWS, base64url-decode segments, JSON-parse header +
 *      payload.
 *   2. Reject unless header.alg === "RS256".
 *   3. Verify the signature (RSA-SHA256) using x5c[0].publicKey over
 *      the ASCII bytes `<header_b64>.<payload_b64>` (per JWS §5.2).
 *   4. Assert payload.nonce base64 === SHA-256(authData || clientDataHash).
 *   5. Assert leaf CN === "attest.android.com".
 *   6. Assert `basicIntegrity === true`; if `enforceCtsCheck` is
 *      true (default), also assert `ctsProfileMatch === true`
 *      (matching @simplewebauthn v13.2's `attestationSafetyNetEnforceCTSCheck`
 *      knob).
 *   7. Assert `timestampMs` inside the allowed window.
 *   8. Verify chain against RP-supplied anchors (Google hardware
 *      root in prod).
 */

import { createHash } from 'node:crypto';
import { concat } from '../internal/bytes.js';
import { parseCompactJwsWithX5c, verifyJwsSignature } from '../internal/jws-x5c.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { hasSubjectAttribute } from '../x509/subject.js';
import { isString } from '@exortek/shared/predicates';
import { attestationInvalid } from '../internal/guards.js';
import { assertAttStmtMap, resolveTrustPath } from './_common.js';

const LEAF_CN = 'attest.android.com';
const DEFAULT_TIMESTAMP_WINDOW_MS = 5 * 60_000; // 5 minutes either side

/**
 * `attStmt.response` as text, once `ver` and `response` are well formed.
 *
 * @param {Map<unknown, unknown>} attStmt
 * @returns {string} the compact JWS
 */
function readResponse(attStmt) {
  const ver = attStmt.get('ver');
  const response = attStmt.get('response');
  if (!isString(ver) || ver.length === 0) {
    throw attestationInvalid('android-safetynet: attStmt.ver missing or not a string');
  }
  if (!(response instanceof Uint8Array) || response.byteLength === 0) {
    throw attestationInvalid('android-safetynet: attStmt.response missing or not a byte string');
  }

  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(response);
  } catch (err) {
    throw attestationInvalid('android-safetynet: response is not valid UTF-8', {
      cause: err,
    });
  }
}

/**
 * The claims of the verified JWS: nonce, leaf name, integrity flags, timestamp.
 *
 * @param {Record<string, any>} payload
 * @param {object} expected
 * @param {import('node:crypto').X509Certificate} expected.leaf
 * @param {Uint8Array} expected.authDataBytes
 * @param {Uint8Array} expected.clientDataHash
 * @param {boolean} expected.enforceCtsCheck
 * @param {number} expected.timestampWindowMs
 * @param {number} expected.now
 * @returns {number} `payload.timestampMs`
 */
function assertPayload(payload, { leaf, authDataBytes, clientDataHash, enforceCtsCheck, timestampWindowMs, now }) {
  // Nonce check.
  const expectedNonceB64 = createHash('sha256').update(concat(authDataBytes, clientDataHash)).digest('base64');
  if (payload.nonce !== expectedNonceB64) {
    throw attestationInvalid(
      `android-safetynet: payload.nonce does not equal base64(SHA-256(authData || clientDataHash))`,
    );
  }

  // Leaf CN check — WebAuthn L3 §8.5 step 3. Compare the parsed CN
  // attribute exactly: a regex over the flattened subject was fooled both
  // by a suffix (`CN=attest.android.com.attacker.example`) and by an
  // escaped comma inside another value (`CN=evil\,CN=attest.android.com`).
  if (!hasSubjectAttribute(leaf.subject, 'CN', LEAF_CN, { ignoreCase: true })) {
    throw attestationInvalid(
      `android-safetynet: leaf subject CN must be "${LEAF_CN}" (got "${leaf.subject.replace(/\n/g, ' ')}")`,
    );
  }

  // Integrity flags.
  if (payload.basicIntegrity !== true) {
    throw attestationInvalid('android-safetynet: payload.basicIntegrity is not true');
  }
  if (enforceCtsCheck && payload.ctsProfileMatch !== true) {
    throw attestationInvalid(
      'android-safetynet: payload.ctsProfileMatch is not true (disable with enforceCtsCheck: false)',
    );
  }

  // Timestamp — accept ±window either side of `now`.
  if (typeof payload.timestampMs !== 'number' || !Number.isFinite(payload.timestampMs)) {
    throw attestationInvalid('android-safetynet: payload.timestampMs missing or not a finite number');
  }
  if (Math.abs(now - payload.timestampMs) > timestampWindowMs) {
    throw attestationInvalid(
      `android-safetynet: payload.timestampMs (${payload.timestampMs}) is outside the ±${timestampWindowMs}ms window from now (${now})`,
    );
  }
  return payload.timestampMs;
}

/**
 * @param {Omit<import('./_common.js').AttestationInput, 'attestedCredentialData'> & {
 *   enforceCtsCheck?: boolean,
 *   timestampWindowMs?: number,
 *   now?: number,
 * }} params
 *   `enforceCtsCheck` (default `true`) matches `attestationSafetyNetEnforceCTSCheck`
 *   from `@simplewebauthn/server` v13.2; `timestampWindowMs` is the tolerance
 *   either side of `now` (epoch ms, defaults to `Date.now()`).
 * @returns {{
 *   format: 'android-safetynet',
 *   trustPath: 'trust-anchor' | 'no-anchor',
 *   certChain: import('node:crypto').X509Certificate[],
 *   ctsProfileMatch: boolean,
 *   basicIntegrity: boolean,
 *   timestampMs: number,
 * }}
 */
export function verifyAndroidSafetynet(params) {
  const {
    attStmt,
    authDataBytes,
    clientDataHash,
    trustAnchors,
    enforceCtsCheck = true,
    timestampWindowMs = DEFAULT_TIMESTAMP_WINDOW_MS,
    now = Date.now(),
    allowCriticalExtensions,
    allowWeakCertAlgorithms,
  } = params;

  assertAttStmtMap(attStmt, 'android-safetynet');
  const responseStr = readResponse(attStmt);
  const { decodePayload, signature, signingInput, chain } = parseCompactJwsWithX5c(responseStr, {
    code: ErrorCode.ATTESTATION_INVALID,
    label: 'android-safetynet',
    algs: ['RS256'],
  });
  const leaf = chain[0];

  if (!verifyJwsSignature('RS256', leaf.publicKey, signingInput, signature)) {
    throw new PasskeyError(
      ErrorCode.SIGNATURE_INVALID,
      'android-safetynet: JWS signature does not verify against leaf certificate',
    );
  }

  const payload = decodePayload();
  const timestampMs = assertPayload(payload, {
    leaf,
    authDataBytes,
    clientDataHash,
    enforceCtsCheck,
    timestampWindowMs,
    now,
  });

  // Trust anchor chain verify.
  const trustPath = resolveTrustPath(
    { chain, trustAnchors, allowCriticalExtensions, allowWeakCertAlgorithms },
    'android-safetynet',
  );

  return {
    format: 'android-safetynet',
    trustPath,
    certChain: chain,
    ctsProfileMatch: payload.ctsProfileMatch === true,
    basicIntegrity: true,
    timestampMs,
  };
}
