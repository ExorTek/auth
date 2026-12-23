import { PasskeyError, ErrorCode } from '../errors.js';
import { isString, isArray, isObject, isBoolean } from '@exortek/shared/predicates';
import { invalidArgument } from '../internal/guards.js';

/**
 * Decoded `attestationRootCertificates` per metadata statement, so one
 * statement yields one stable anchor array (which `verifyChain` caches in
 * turn) instead of a fresh decode per registration.
 *
 * @type {WeakMap<object, { roots: unknown[], anchors: Uint8Array[] }>}
 */
const rootsCache = new WeakMap();

/**
 * Check an authenticator model against FIDO metadata and collect the trust
 * anchors its metadata statement vouches for.
 *
 * `metadata` is the `buildAaguidIndex()` output. A model is refused when ANY
 * of its status reports is in `rejectStatuses` (default
 * {@link COMPROMISED_STATUSES}) — a model once reported compromised stays
 * suspect even if a later report is a plain certification. An AAGUID the
 * metadata does not list is accepted unless `requireMetadata` is set.
 *
 * The AAGUID is what the authenticator claims. Only a chain verified to the
 * model's roots proves it: with `fmt: 'none'` (or no anchor) a client can send
 * a zero AAGUID to skip `rejectStatuses`, or copy a listed one. So
 * `rejectStatuses` without `requireTrustAnchor` (or `requireMetadata`, which
 * also demands a verified chain) only stops honest clients.
 *
 * When the statement lists `attestationRootCertificates`, those are the only
 * anchors for the model: a chain to one of the caller's generic anchors does
 * not vouch for an AAGUID whose own roots it does not reach. The caller's
 * anchors apply to models without roots and to unlisted AAGUIDs.
 *
 * @param {object} params
 * @param {Record<string, any>} params.metadata
 * @param {string} params.aaguid  hyphenated AAGUID of the attested credential
 * @param {Array<unknown> | undefined} params.trustAnchors  anchors the caller configured for the format
 * @param {readonly string[]} params.rejectStatuses
 * @param {boolean} params.requireMetadata
 * @returns {{ anchors: Array<unknown> | undefined, entry: object | undefined }}
 */
export function applyMetadata({ metadata, aaguid, trustAnchors, rejectStatuses, requireMetadata }) {
  // buildAaguidIndex keys are lower-case; so is authData's AAGUID string,
  // but do not depend on it.
  const entry = metadata[aaguid.toLowerCase()];
  if (!entry) {
    if (requireMetadata) {
      throw new PasskeyError(
        ErrorCode.MDS_METADATA_MISSING,
        `registration.finish: authenticator ${aaguid} is not in the supplied metadata (requireMetadata is set)`,
      );
    }
    return { anchors: trustAnchors, entry: undefined };
  }

  const reports = isArray(entry.statusReports) ? entry.statusReports : [];
  const bad = reports.find((/** @type {any} */ r) => isString(r?.status) && rejectStatuses.includes(r.status));
  if (bad) {
    throw new PasskeyError(
      ErrorCode.MDS_STATUS_REJECTED,
      `registration.finish: authenticator ${aaguid} (${entry.name}) has a ${bad.status} status report in the FIDO metadata`,
    );
  }

  const statement = entry.statement;
  const roots = statement?.attestationRootCertificates;
  if (roots === undefined || (isArray(roots) && roots.length === 0)) {
    return { anchors: trustAnchors, entry };
  }
  if (!isArray(roots) || roots.some(r => !isString(r) || r.length === 0)) {
    throw new PasskeyError(
      ErrorCode.MDS_BLOB_INVALID,
      `registration.finish: metadata for ${aaguid} has a malformed attestationRootCertificates`,
    );
  }
  const cached = isObject(statement) ? rootsCache.get(statement) : undefined;
  if (cached !== undefined && cached.roots === roots && cached.anchors.length === roots.length) {
    return { anchors: cached.anchors, entry };
  }
  const anchors = roots.map(r => new Uint8Array(Buffer.from(r, 'base64')));
  if (isObject(statement)) {
    rootsCache.set(statement, { roots, anchors });
  }
  return { anchors, entry };
}

/**
 * Validate the `metadata` / `rejectStatuses` / `requireMetadata` options.
 *
 * @param {{ metadata?: unknown, rejectStatuses?: unknown, requireMetadata?: unknown }} options
 */
export function assertMetadataOptions({ metadata, rejectStatuses, requireMetadata }) {
  const bad = (/** @type {string} */ message) => invalidArgument(`registration.finish: ${message}`);
  if (metadata !== undefined && (!isObject(metadata) || isArray(metadata))) {
    throw bad('metadata must be the buildAaguidIndex() result');
  }
  if (rejectStatuses !== undefined && (!isArray(rejectStatuses) || rejectStatuses.some(s => !isString(s)))) {
    throw bad('rejectStatuses must be an array of status strings');
  }
  if (requireMetadata !== undefined && !isBoolean(requireMetadata)) {
    throw bad('requireMetadata must be a boolean');
  }
  if ((rejectStatuses !== undefined || requireMetadata === true) && metadata === undefined) {
    throw bad('rejectStatuses and requireMetadata need metadata');
  }
}
