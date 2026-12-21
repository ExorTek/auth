/**
 * FIDO Metadata Service v3 (MDS3) blob verifier + AAGUID index
 * builder.
 *
 * Public API for the `@exortek/passkey/mds` subpath. The MDS3 blob
 * is a compact JWS (`<header>.<payload>.<sig>`) whose payload is a
 * JSON MetadataBLOBPayload with per-authenticator statements. The
 * signature chains up to the FIDO Alliance MDS3 root CA.
 *
 * We DO NOT bundle the FIDO MDS3 root CA — it changes on rotation,
 * and pinning the wrong one would silently reject legitimate blobs.
 * The caller supplies `rootAnchors` (fetched from the FIDO
 * Alliance website or vendored into their own trust store).
 *
 * Live URL: https://mds3.fidoalliance.org/  (recommended cadence:
 * daily fetch, cache the blob until nextUpdate).
 *
 * Reference: FIDO Metadata Service v3.0
 * (https://fidoalliance.org/specs/mds/fido-metadata-service-v3.0-ps-20210518.html).
 */

import { createVerify, X509Certificate } from 'node:crypto';
import { base64url } from '@exortek/crypto/encode';
import { verifyChain, toCertificates } from './x509/chain.js';
import { PasskeyError, ErrorCode } from './errors.js';
import { isString, isArray, isObject, isInteger } from '@exortek/shared/predicates';

function decodeBase64UrlBytes(str, label) {
  try {
    return new Uint8Array(base64url.decode(str));
  } catch (err) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, `mds: ${label} is not valid base64url (${err.message})`);
  }
}

function decodeJsonSegment(str, label) {
  const bytes = decodeBase64UrlBytes(str, label);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch (err) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, `mds: ${label} is not valid UTF-8 (${err.message})`);
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, `mds: ${label} is not valid JSON (${err.message})`);
  }
}

/**
 * Verify an MDS3 blob and return the parsed payload plus a chain
 * of X509Certificates. Throws on any failure.
 *
 * @param {string} jwsCompact
 * @param {object} options
 * @param {Array<import('node:crypto').X509Certificate | Uint8Array | string>} options.rootAnchors
 * @param {number} [options.now]  epoch ms; defaults to Date.now()
 * @param {boolean} [options.requireFresh=false]  refuse a blob past its `nextUpdate` (`MDS_BLOB_STALE`)
 * @param {number} [options.graceMs=0]  how long past `nextUpdate` a blob is still accepted with `requireFresh`
 * @param {number} [options.minNo]  refuse a blob whose serial `no` is lower (`MDS_BLOB_STALE`): store the last accepted `no` and pass it back to stop a replayed older blob
 * @returns {{
 *   header: Record<string, unknown>,
 *   payload: {
 *     legalHeader?: string,
 *     no: number,
 *     nextUpdate: string,
 *     entries: Array<Record<string, unknown>>,
 *   },
 *   certChain: import('node:crypto').X509Certificate[],
 * }}
 */
export function verifyMdsBlob(jwsCompact, options) {
  if (!isString(jwsCompact) || jwsCompact.length === 0) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: jwsCompact must be a non-empty string');
  }
  if (!options || !isArray(options.rootAnchors) || options.rootAnchors.length === 0) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: rootAnchors (non-empty array) is required');
  }
  if (options.requireFresh !== undefined && typeof options.requireFresh !== 'boolean') {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'mds: requireFresh must be a boolean');
  }
  if (options.graceMs !== undefined && !(isInteger(options.graceMs) && options.graceMs >= 0)) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'mds: graceMs must be a non-negative integer (milliseconds)');
  }
  if (options.minNo !== undefined && !isInteger(options.minNo)) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'mds: minNo must be an integer');
  }
  const parts = jwsCompact.split('.');
  if (parts.length !== 3) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: JWS must have three segments');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeJsonSegment(headerB64, 'header');
  const payload = decodeJsonSegment(payloadB64, 'payload');
  const sig = decodeBase64UrlBytes(sigB64, 'signature');
  if (!isObject(header) || !isObject(payload)) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: JWS header and payload must be objects');
  }

  if (header.alg !== 'RS256' && header.alg !== 'ES256') {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, `mds: header.alg must be RS256 or ES256 (got "${header.alg}")`);
  }
  if (!isArray(header.x5c) || header.x5c.length === 0) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: header.x5c must be a non-empty array');
  }
  const chain = header.x5c.map((b64, i) => {
    try {
      return new X509Certificate(Buffer.from(b64, 'base64'));
    } catch (err) {
      throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, `mds: x5c[${i}] not a valid certificate (${err.message})`);
    }
  });
  const leaf = chain[0];

  // Signature verifies over ASCII bytes of `<header>.<payload>`.
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const digest = header.alg === 'RS256' ? 'RSA-SHA256' : 'SHA256';
  const v = createVerify(digest);
  v.update(signingInput);
  const opts = header.alg === 'ES256' ? { key: leaf.publicKey, dsaEncoding: 'der' } : leaf.publicKey;
  if (!v.verify(opts, sig)) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: JWS signature does not verify against leaf certificate');
  }

  // Chain terminates at an RP-supplied root.
  try {
    verifyChain({
      x5c: chain,
      trustAnchors: toCertificates(options.rootAnchors),
      now: options.now ? new Date(options.now) : undefined,
    });
  } catch (err) {
    throw new PasskeyError(ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING, `mds: ${err.message}`);
  }

  if (!isObject(payload) || !isArray(payload.entries)) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: payload.entries must be an array');
  }
  if (typeof payload.no !== 'number') {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: payload.no must be a number');
  }
  if (options.minNo !== undefined && payload.no < options.minNo) {
    throw new PasskeyError(
      ErrorCode.MDS_BLOB_STALE,
      `mds: blob no ${payload.no} is older than the last accepted blob (minNo ${options.minNo}) — a replayed blob predates later REVOKED reports`,
    );
  }
  if (options.requireFresh === true) {
    // nextUpdate is a plain YYYY-MM-DD date; the blob is current for that whole day.
    const day =
      isString(payload.nextUpdate) && /^\d{4}-\d{2}-\d{2}$/.test(payload.nextUpdate) ? payload.nextUpdate : null;
    const deadline = day === null ? Number.NaN : Date.parse(`${day}T23:59:59.999Z`);
    if (Number.isNaN(deadline)) {
      throw new PasskeyError(
        ErrorCode.MDS_BLOB_INVALID,
        'mds: requireFresh needs payload.nextUpdate to be a YYYY-MM-DD date',
      );
    }
    if ((options.now ?? Date.now()) > deadline + (options.graceMs ?? 0)) {
      throw new PasskeyError(ErrorCode.MDS_BLOB_STALE, `mds: blob is past its nextUpdate (${payload.nextUpdate})`);
    }
  }

  return { header, payload, certChain: chain };
}

/**
 * FIDO statuses that mean an authenticator model must not be trusted:
 * a revoked model, or any reported key / user-verification compromise.
 */
export const COMPROMISED_STATUSES = Object.freeze([
  'REVOKED',
  'ATTESTATION_KEY_COMPROMISE',
  'USER_VERIFICATION_BYPASS',
  'USER_KEY_REMOTE_COMPROMISE',
  'USER_KEY_PHYSICAL_COMPROMISE',
]);

/**
 * The status that is current: the report with the latest `effectiveDate`
 * (MDS3 does not promise an array order), falling back to array position
 * for reports without a date — MDS lists oldest first, and a later array
 * element wins a tie.
 *
 * @param {Array<{ status?: unknown, effectiveDate?: unknown }>} reports
 * @returns {string | undefined}
 */
function currentStatus(reports) {
  let best;
  let bestTime = Number.NEGATIVE_INFINITY;
  for (const report of reports) {
    if (!isString(report?.status)) {
      continue;
    }
    const time = isString(report.effectiveDate) ? Date.parse(report.effectiveDate) : Number.NaN;
    const t = Number.isNaN(time) ? Number.NEGATIVE_INFINITY : time;
    if (best === undefined || t >= bestTime) {
      best = report.status;
      bestTime = t;
    }
  }
  return best;
}

/**
 * Build a `{ aaguid: entry }` index from an MDS3 payload.
 *
 * Each entry keeps the FIDO `statusReports`, the current `status` (latest
 * `effectiveDate`) and `compromised`: true when ANY report is a
 * {@link COMPROMISED_STATUSES} value — a model once reported compromised stays
 * suspect even if a later report is a plain certification.
 *
 * @param {{ entries: Array<Record<string, unknown>> }} mdsPayload
 * @returns {Record<string, { name: string, statement: object, statusReports: object[], status: string | undefined, compromised: boolean }>}
 */
export function buildAaguidIndex(mdsPayload) {
  if (!mdsPayload || !isArray(mdsPayload.entries)) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: buildAaguidIndex requires a payload with .entries');
  }
  // Keys come from the blob — no prototype for them to collide with.
  const out = Object.create(null);
  for (const entry of mdsPayload.entries) {
    const statement = entry?.metadataStatement;
    if (!statement) {
      continue;
    }
    const aaguid = statement.aaguid || entry.aaguid;
    if (!isString(aaguid) || aaguid.length === 0) {
      continue;
    }
    const name = statement.description ?? aaguid;
    const statusReports = isArray(entry.statusReports) ? entry.statusReports : [];
    out[aaguid] = {
      name,
      statement,
      statusReports,
      status: currentStatus(statusReports),
      compromised: statusReports.some(r => COMPROMISED_STATUSES.includes(r?.status)),
    };
  }
  return out;
}
