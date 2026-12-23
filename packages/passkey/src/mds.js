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

import { chainFailure, verifyChain } from './x509/chain.js';
import { PasskeyError, ErrorCode } from './errors.js';
import { parseCompactJwsWithX5c, verifyJwsSignature } from './internal/jws-x5c.js';
import { hasSubjectAttribute } from './x509/subject.js';
import { findExtension, readChildren, readTlv, TAG } from './asn1/der.js';
import { isString, isArray, isObject, isInteger } from '@exortek/shared/predicates';
import { invalidArgument } from './internal/guards.js';

export { PasskeyError, ErrorCode };

/** The host name the FIDO Alliance signs MDS3 blobs under. */
const FIDO_MDS_SIGNER = 'mds.fidoalliance.org';
const SUBJECT_ALT_NAME_OID = '2.5.29.17';
// GeneralName dNSName: [2] IMPLICIT IA5String.
const SAN_DNS_NAME_TAG = 0x82;

/**
 * The dNSName entries of a certificate's subjectAltName, read from the DER
 * (Node's `subjectAltName` string needs unquoting to be read safely).
 *
 * @param {Uint8Array} der
 * @returns {string[]}
 */
function sanDnsNames(der) {
  const san = findExtension(der, SUBJECT_ALT_NAME_OID);
  if (san === null) {
    return [];
  }
  const names = readTlv(san);
  if (names.tag !== TAG.SEQUENCE) {
    return [];
  }
  return readChildren(names.contents)
    .filter(name => name.tag === SAN_DNS_NAME_TAG)
    .map(name => Buffer.from(name.contents).toString('latin1'));
}

/**
 * Refuse a blob whose signing certificate is not issued to `name` (subject
 * CN or a SAN dNSName, compared ignoring case). The FIDO MDS3 root is a
 * general-purpose public root: without this any certificate under it, a
 * TLS server certificate included, could sign a blob.
 *
 * @param {import('node:crypto').X509Certificate} leaf
 * @param {string} name
 */
function assertSignerName(leaf, name) {
  let dnsNames;
  try {
    dnsNames = sanDnsNames(new Uint8Array(leaf.raw));
  } catch (err) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: signing certificate has a malformed subjectAltName', {
      cause: err,
    });
  }
  const want = name.toLowerCase();
  if (
    hasSubjectAttribute(leaf.subject, 'CN', name, { ignoreCase: true }) ||
    dnsNames.some(n => n.toLowerCase() === want)
  ) {
    return;
  }
  throw new PasskeyError(
    ErrorCode.MDS_BLOB_INVALID,
    `mds: blob signing certificate is not issued to "${name}" (subject CN or SAN dNSName); pass signerName for a private MDS, or signerName: false to skip the check`,
  );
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
 * @param {string | false} [options.signerName='mds.fidoalliance.org']
 *   The name the signing certificate must carry, as its subject CN or a
 *   SAN dNSName (`MDS_BLOB_INVALID` otherwise). Pass your host name for a
 *   private MDS, or `false` to skip the check.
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
    throw invalidArgument('mds: requireFresh must be a boolean');
  }
  if (options.graceMs !== undefined && !(isInteger(options.graceMs) && options.graceMs >= 0)) {
    throw invalidArgument('mds: graceMs must be a non-negative integer (milliseconds)');
  }
  if (options.minNo !== undefined && !isInteger(options.minNo)) {
    throw invalidArgument('mds: minNo must be an integer');
  }
  const { signerName = FIDO_MDS_SIGNER } = options;
  if (signerName !== false && !(isString(signerName) && signerName.length > 0)) {
    throw invalidArgument('mds: signerName must be a non-empty string, or false to skip the check');
  }
  const { header, decodePayload, signature, signingInput, chain } = parseCompactJwsWithX5c(jwsCompact, {
    code: ErrorCode.MDS_BLOB_INVALID,
    label: 'mds',
    algs: ['RS256', 'ES256'],
  });
  if (!verifyJwsSignature(/** @type {'RS256' | 'ES256'} */ (header.alg), chain[0].publicKey, signingInput, signature)) {
    throw new PasskeyError(ErrorCode.MDS_BLOB_INVALID, 'mds: JWS signature does not verify against leaf certificate');
  }

  // Chain terminates at an RP-supplied root.
  try {
    verifyChain({
      x5c: chain,
      trustAnchors: options.rootAnchors,
      now: options.now ? new Date(options.now) : undefined,
    });
  } catch (err) {
    throw chainFailure('mds', err);
  }
  if (signerName !== false) {
    assertSignerName(chain[0], signerName);
  }

  // Only a blob from the right signer is worth decoding: a multi-megabyte
  // payload is parsed after every check above has passed.
  const payload = decodePayload();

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

  return { header, payload: /** @type {any} */ (payload), certChain: chain };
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
 * Build a `{ aaguid: entry }` index from an MDS3 payload. Keys are the
 * lower-case AAGUID.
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
    const statement = /** @type {any} */ (entry?.metadataStatement);
    if (!statement) {
      continue;
    }
    const aaguid = statement.aaguid || entry.aaguid;
    if (!isString(aaguid) || aaguid.length === 0) {
      continue;
    }
    const name = statement.description ?? aaguid;
    const statusReports = isArray(entry.statusReports) ? entry.statusReports : [];
    // Look-ups use the lower-case hyphenated form authData yields; a blob
    // entry in another case would otherwise be a silent miss.
    out[aaguid.toLowerCase()] = {
      name,
      statement,
      statusReports,
      status: currentStatus(statusReports),
      compromised: statusReports.some(r => COMPROMISED_STATUSES.includes(r?.status)),
    };
  }
  return out;
}
